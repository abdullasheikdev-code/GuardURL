"""Unit tests for Phase 3 fast-path inference-service (no Docker required)."""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import logging
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from fastapi.testclient import TestClient
from guardurl_schemas import validate_event

ROOT_DIR = Path(__file__).resolve().parents[2]
INFERENCE_DIR = ROOT_DIR / "services" / "inference-service"
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from app.config import Settings  # noqa: E402
from app.logging_json import JsonLogFormatter, sanitize_url_for_log  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import mint_jwt_token  # noqa: E402


class _FakeRedisPipeline:
    def __init__(self, backend: _FakeRedisBackend) -> None:
        self._backend = backend
        self._ops: list[tuple[str, tuple[Any, ...]]] = []

    async def __aenter__(self) -> _FakeRedisPipeline:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute_command(self, *args: Any) -> None:
        self._ops.append(("cmd", args))

    def get(self, key: str) -> None:
        self._ops.append(("get", (key,)))

    def hmget(self, key: str, fields: list[str]) -> None:
        self._ops.append(("hmget", (key, fields)))

    async def execute(self) -> list[Any]:
        out: list[Any] = []
        for kind, args in self._ops:
            if kind == "cmd":
                out.append(await self._backend.execute_command(*args))
            elif kind == "get":
                out.append(await self._backend.get(args[0]))
            elif kind == "hmget":
                out.append(await self._backend.hmget(args[0], args[1]))
        return out


class _FakeRedisBackend:
    """In-memory async Redis + RedisBloom + Lua sliding-window stub."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.blooms: dict[str, set[str]] = {}
        self.rate_buckets: dict[str, list[int]] = {}

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None

    def pipeline(self, transaction: bool = False) -> _FakeRedisPipeline:
        return _FakeRedisPipeline(self)

    async def execute_command(self, *args: Any) -> Any:
        cmd = str(args[0]).upper()
        if cmd == "BF.EXISTS":
            key, item = str(args[1]), str(args[2])
            return 1 if item in self.blooms.get(key, set()) else 0
        if cmd == "BF.ADD":
            key, item = str(args[1]), str(args[2])
            bucket = self.blooms.setdefault(key, set())
            existed = item in bucket
            bucket.add(item)
            return 0 if existed else 1
        raise RuntimeError(f"Unsupported fake command: {cmd}")

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def setex(self, key: str, ttl: int, value: str) -> bool:
        self.kv[key] = value
        self.ttls[key] = ttl
        return True

    async def hmget(self, key: str, fields: list[str]) -> list[str | None]:
        h = self.hashes.get(key, {})
        return [h.get(f) for f in fields]

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def hset(self, key: str, field: str, value: str) -> int:
        h = self.hashes.setdefault(key, {})
        is_new = 0 if field in h else 1
        h[field] = value
        return is_new

    async def hdel(self, key: str, field: str) -> int:
        h = self.hashes.get(key, {})
        if field in h:
            del h[field]
            return 1
        return 0

    async def eval(
        self, script: str, numkeys: int, key: str, now_ms: int, window_ms: int, limit: int, member: str
    ) -> list[int]:
        dq = self.rate_buckets.setdefault(key, [])
        cutoff = int(now_ms) - int(window_ms)
        dq[:] = [ts for ts in dq if ts > cutoff]
        if len(dq) >= int(limit):
            oldest = dq[0]
            reset_ms = max(1000, int(window_ms) - (int(now_ms) - oldest))
            return [0, len(dq), reset_ms]
        dq.append(int(now_ms))
        return [1, len(dq), int(window_ms)]


class _FakeKafkaProducerImpl:
    """In-memory confluent_kafka.Producer stand-in capturing produced records & callbacks."""

    records: list[dict[str, Any]] = []
    fail_once: bool = False

    def __init__(self, conf: dict[str, Any]) -> None:
        self.conf = conf

    def produce(
        self,
        *,
        topic: str,
        key: bytes,
        value: bytes,
        on_delivery: Any = None,
    ) -> None:
        if _FakeKafkaProducerImpl.fail_once:
            _FakeKafkaProducerImpl.fail_once = False
            from confluent_kafka import KafkaException

            raise KafkaException("Simulated broker saturation")
        _FakeKafkaProducerImpl.records.append(
            {"topic": topic, "key": key.decode("utf-8"), "value": json.loads(value.decode("utf-8"))}
        )
        if on_delivery is not None:
            on_delivery(None, None)

    def poll(self, timeout: float = 0.0) -> int:
        return 0

    def flush(self, timeout: float = 2.0) -> int:
        return 0


def _test_settings() -> Settings:
    return Settings(
        GUARDURL_ENV="local",
        JWT_SECRET="unit-test-super-secret-signing-key-32bytes!",
        INFERENCE_ALLOW_DEMO_AUTH=True,
        KAFKA_SLOW_PATH_ENABLED=True,
        REDIS_HOST="127.0.0.1",
        REDIS_PORT=6380,
        POSTGRES_PASSWORD="",
    )


@pytest.fixture()
def client_and_fakes(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, _FakeRedisBackend, Settings]:
    _FakeKafkaProducerImpl.records.clear()
    _FakeKafkaProducerImpl.fail_once = False
    fake_redis = _FakeRedisBackend()

    import app.cache as cache_mod
    import app.producer as producer_mod

    monkeypatch.setattr(cache_mod.aioredis, "from_url", lambda *args, **kwargs: fake_redis)
    monkeypatch.setattr(producer_mod, "Producer", _FakeKafkaProducerImpl)

    settings = _test_settings()
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        yield client, fake_redis, settings


def _make_auth_header(
    settings: Settings,
    *,
    tenant_id: str,
    tenant_slug: str = "tenant-a",
    role: str = "ANALYST",
    scopes: list[str] | None = None,
    rate_limit_rpm: int = 600,
) -> dict[str, str]:
    effective_scopes = (
        scopes
        if scopes is not None
        else (
            ["scan:read", "scan:write", "policy:read", "policy:write", "admin:model", "admin:bloom"]
            if role == "ADMIN"
            else (
                ["scan:read", "scan:write", "policy:read", "policy:write"]
                if role == "ANALYST"
                else ["scan:read", "policy:read"]
            )
        )
    )
    token, _ = mint_jwt_token(
        settings=settings,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        actor_id=f"{role.lower()}@{tenant_slug}.test",
        role=role,  # type: ignore[arg-type]
        scopes=effective_scopes,
        key_prefix=f"test_{tenant_slug[:6]}",
        rate_limit_rpm=rate_limit_rpm,
    )
    return {"Authorization": f"Bearer {token}"}


def test_health_ready_metrics_and_security_headers(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, _ = client_and_fakes
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json()["service"] == "inference-service"
    assert hz.headers["X-Content-Type-Options"] == "nosniff"
    assert hz.headers["X-Frame-Options"] == "DENY"
    assert hz.headers["Referrer-Policy"] == "no-referrer"
    assert hz.headers["Cache-Control"] == "no-store"

    rz = client.get("/readyz")
    assert rz.status_code == 200
    body = rz.json()
    assert body["ready"] is True
    assert body["model_loaded"] is True
    assert body["redis_reachable"] is True
    assert body["bloom_available"] is True

    m = client.get("/metrics")
    assert m.status_code == 200
    assert "guardurl_inference_latency_ms" in m.text


def test_auth_rejection_and_forged_tenant_id_blocked(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, settings = client_and_fakes
    # Unauthenticated request rejected
    unauth = client.post("/v1/scan", json={"url": "https://docs.python.org/3/"})
    assert unauth.status_code == 401

    # Invalid JWT rejected
    bad = client.post(
        "/v1/scan",
        json={"url": "https://docs.python.org/3/"},
        headers={"Authorization": "Bearer not.a.real.jwt"},
    )
    assert bad.status_code == 401

    # Client attempting to spoof tenant_id in request body is rejected loudly with 422
    tenant_a = str(uuid.uuid4())
    forged = client.post(
        "/v1/scan",
        json={
            "url": "https://docs.python.org/3/",
            "tenant_id": "99999999-9999-4999-8999-999999999999",
        },
        headers=_make_auth_header(settings, tenant_id=tenant_a),
    )
    assert forged.status_code == 422


def test_rbac_viewer_cannot_scan_or_mutate_admin_routes(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, settings = client_and_fakes
    tenant_a = str(uuid.uuid4())
    viewer_hdr = _make_auth_header(settings, tenant_id=tenant_a, role="VIEWER")
    analyst_hdr = _make_auth_header(settings, tenant_id=tenant_a, role="ANALYST")
    admin_hdr = _make_auth_header(settings, tenant_id=tenant_a, role="ADMIN")

    # VIEWER can read telemetry/policy lists, cannot execute scan or mutate lists
    assert client.get("/v1/telemetry/fastpath", headers=viewer_hdr).status_code == 200
    assert client.get("/v1/policy/lists", headers=viewer_hdr).status_code == 200
    assert (
        client.post("/v1/scan", json={"url": "https://example.org"}, headers=viewer_hdr).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/policy/lists",
            json={"target_type": "host", "target_value": "evil.test", "action": "BLOCK"},
            headers=viewer_hdr,
        ).status_code
        == 403
    )

    # ANALYST cannot trigger ADMIN model reload or Bloom insertion
    assert client.post("/v1/admin/model/reload", headers=analyst_hdr).status_code == 403
    assert (
        client.post("/v1/admin/bloom", json={"url": "https://bad.test"}, headers=analyst_hdr).status_code
        == 403
    )

    # ADMIN succeeds on admin routes
    assert client.post("/v1/admin/model/reload", headers=admin_hdr).status_code == 200


def test_cache_tiers_and_adr007_tenant_isolation(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, fake_redis, settings = client_and_fakes
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())
    hdr_a = _make_auth_header(settings, tenant_id=tenant_a, tenant_slug="tenant-a", role="ADMIN")
    hdr_b = _make_auth_header(settings, tenant_id=tenant_b, tenant_slug="tenant-b", role="ANALYST")

    phish_url = "http://paypal.verify-account-01.xyz/login/update?session=88412"

    # 1. Cold scan -> ONNX_COMPUTE + cached globally in verdict:{url_hash}
    r1 = client.post("/v1/scan", json={"url": phish_url}, headers=hdr_a)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["tenant_id"] == tenant_a
    assert d1["cache_tier"] == "ONNX_COMPUTE"
    assert d1["verdict"] == "BLOCK"
    cached_json = json.loads(fake_redis.kv[f"verdict:{d1['url_hash']}"])
    assert "tenant_id" not in cached_json
    assert "policy_override" not in cached_json

    # 2. Second scan -> REDIS_HIT from shared global verdict key
    r2 = client.post("/v1/scan", json={"url": phish_url}, headers=hdr_b)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["tenant_id"] == tenant_b
    assert d2["cache_tier"] == "REDIS_HIT"
    assert d2["latency_ms"]["onnx_inference"] == 0.0
    assert d2["verdict"] == "BLOCK"

    # 3. Tenant A adds host allowlist -> ONLY Tenant A sees ALLOW (ADR-007 post-lookup override)
    p_res = client.post(
        "/v1/policy/lists",
        json={"target_type": "host", "target_value": d1["normalized_host"], "action": "ALLOW"},
        headers=hdr_a,
    )
    assert p_res.status_code == 200

    r_a_override = client.post("/v1/scan", json={"url": phish_url}, headers=hdr_a)
    assert r_a_override.status_code == 200
    da = r_a_override.json()
    assert da["verdict"] == "ALLOW"
    assert da["global_verdict"] == "BLOCK"
    assert da["policy_override"] == "TENANT_ALLOWLIST"

    # Tenant B remains unaffected
    r_b_check = client.post("/v1/scan", json={"url": phish_url}, headers=hdr_b)
    assert r_b_check.status_code == 200
    assert r_b_check.json()["verdict"] == "BLOCK"
    assert r_b_check.json()["policy_override"] is None

    # 4. Known-bad Bloom insertion short-circuits directly to BLOOM_HIT
    bloom_url = "https://zero-day-dropper.example.org/payload.bin"
    assert client.post("/v1/admin/bloom", json={"url": bloom_url}, headers=hdr_a).status_code == 200
    r_bloom = client.post("/v1/scan", json={"url": bloom_url}, headers=hdr_b)
    assert r_bloom.status_code == 200
    assert r_bloom.json()["cache_tier"] == "BLOOM_HIT"
    assert r_bloom.json()["bloom_hit"] is True
    assert r_bloom.json()["verdict"] == "BLOCK"


def test_kafka_slow_path_contract_and_dlq_on_error(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, settings = client_and_fakes
    tenant_a = str(uuid.uuid4())
    hdr = _make_auth_header(settings, tenant_id=tenant_a)
    uncertain_url = "https://turingpc.vercel.app/produtos/417040/gift-card-netshoes-30-reais"

    res = client.post("/v1/scan", json={"url": uncertain_url}, headers=hdr)
    assert res.status_code == 200
    payload = res.json()
    assert payload["slow_path_dispatch"]["dispatched"] is True
    assert len(_FakeKafkaProducerImpl.records) == 1
    msg = _FakeKafkaProducerImpl.records[0]
    assert msg["topic"] == "url.scan.requested"
    assert msg["key"] == f"{tenant_a}:{payload['url_hash']}"
    validate_event("url.scan.requested", msg["value"])

    # Simulate Kafka broker saturation on next uncertain URL -> verifies DLQ fallback
    _FakeKafkaProducerImpl.fail_once = True
    res2 = client.post(
        "/v1/scan",
        json={"url": "https://cdn-login-check.workers.dev/session/start?id=99"},
        headers=hdr,
    )
    assert res2.status_code == 200
    assert res2.json()["slow_path_dispatch"]["dispatched"] is False
    dlq_records = [r for r in _FakeKafkaProducerImpl.records if r["topic"] == "url.scan.requested.dlq"]
    assert len(dlq_records) == 1
    validate_event("url.scan.requested.dlq", dlq_records[0]["value"])


def test_sliding_window_rate_limiting_and_url_redaction(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, settings = client_and_fakes
    tenant_a = str(uuid.uuid4())
    tight_hdr = _make_auth_header(settings, tenant_id=tenant_a, rate_limit_rpm=3)

    secret_url = "https://alice:TopSecret99@login.phish.test/auth?token=tok_live_abc&page=1"
    for expected_rem in (2, 1, 0):
        resp = client.post("/v1/scan", json={"url": secret_url}, headers=tight_hdr)
        assert resp.status_code == 200
        assert int(resp.headers["X-RateLimit-Limit"]) == 3
        assert int(resp.headers["X-RateLimit-Remaining"]) == expected_rem
        ev = resp.json()["slow_path_dispatch"]["event_preview"]
        if ev is not None:
            assert "TopSecret99" not in ev["raw_url"]
            assert "tok_live_abc" not in ev["raw_url"]

    # 4th call within 60s window MUST return 429
    over = client.post("/v1/scan", json={"url": "https://docs.python.org/3/"}, headers=tight_hdr)
    assert over.status_code == 429
    assert over.headers["X-RateLimit-Remaining"] == "0"
    assert int(over.headers["Retry-After"]) >= 1

    # Invalid URL schemes blocked cleanly
    bad_scheme = client.post(
        "/v1/scan",
        json={"url": "javascript:alert(1)"},
        headers=_make_auth_header(settings, tenant_id=tenant_a, rate_limit_rpm=100),
    )
    assert bad_scheme.status_code == 422

    # Log redaction unit check
    sanitized = sanitize_url_for_log(secret_url)
    assert "TopSecret99" not in sanitized
    assert "tok_live_abc" not in sanitized
    fmt = JsonLogFormatter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Token gurl_live_abcdef123456 leaked with Bearer supersecretjwt",
        args=(),
        exc_info=None,
    )
    rendered = fmt.format(rec)
    assert "gurl_live_abcdef123456" not in rendered
    assert "supersecretjwt" not in rendered


def test_warm_fast_path_stays_well_under_25ms_p99(
    client_and_fakes: tuple[TestClient, _FakeRedisBackend, Settings],
) -> None:
    client, _, settings = client_and_fakes
    hdr = _make_auth_header(settings, tenant_id=str(uuid.uuid4()), rate_limit_rpm=5000)
    urls = [
        "https://docs.python.org/3/library/urllib.parse.html",
        "http://paypal.verify-account-01.xyz/login/update",
        "https://github.com/fastapi/fastapi",
        "http://27.222.189.170:53218/i",
    ]
    # Warm up cache + HTTP client
    for u in urls:
        assert client.post("/v1/scan", json={"url": u}, headers=hdr).status_code == 200

    latencies_ms: list[float] = []
    for i in range(80):
        u = f"https://sub{i}.fastpath-bench.example.org/item/{i}?q=ok" if i % 4 == 0 else urls[i % 4]
        t0 = time.perf_counter()
        resp = client.post("/v1/scan", json={"url": u, "include_features": False}, headers=hdr)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert resp.status_code == 200
        latencies_ms.append(resp.json()["latency_ms"]["total"])
        assert elapsed_ms < 50.0

    p99_service = float(np.percentile(latencies_ms, 99))
    assert p99_service < 25.0, f"Service fast-path p99 exceeded 25ms SLA: {p99_service:.2f}ms"


def test_redis_outage_circuit_breaker_preserves_sla(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.cache as cache_mod
    import app.producer as producer_mod
    from redis.exceptions import ConnectionError as RedisConnError

    class _DownRedis:
        async def ping(self) -> bool:
            raise RedisConnError("connection refused")

        async def aclose(self) -> None:
            return None

        def pipeline(self, transaction: bool = False) -> Any:
            raise AssertionError("Should not execute Redis pipeline while circuit is open")

        async def eval(self, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Should skip Redis eval while circuit is open")

    _FakeKafkaProducerImpl.records.clear()
    monkeypatch.setattr(cache_mod.aioredis, "from_url", lambda *args, **kwargs: _DownRedis())
    monkeypatch.setattr(producer_mod, "Producer", _FakeKafkaProducerImpl)

    settings = _test_settings()
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        hdr = _make_auth_header(settings, tenant_id=str(uuid.uuid4()), rate_limit_rpm=5000)
        for i in range(15):
            resp = client.post(
                "/v1/scan",
                json={"url": f"https://sub{i}.degraded.example.org/login"},
                headers=hdr,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["redis_available"] is False
            assert "DEGRADED_REDIS" in resp.headers["X-GuardURL-Cache"]
            assert data["latency_ms"]["total"] < 25.0


def test_redirect_wrapper_unwrapping_across_google_safelinks_and_generic_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.normalize import canonicalize_url

    # 1. Direct unit checks on Google, Outlook SafeLinks, generic ?url/?redirect/?dest, and nesting
    g = canonicalize_url(
        "https://www.google.co.uk/url?q=https%3A%2F%2Fpaypa1-secure.example.com%2Flogin&sa=D"
    )
    assert g.redirect_unwrapped is True
    assert g.wrapper_host == "www.google.co.uk"
    assert g.normalized_host == "paypa1-secure.example.com"
    assert g.normalized_url == "https://paypa1-secure.example.com/login"

    sl = canonicalize_url(
        "https://nam12.safelinks.protection.outlook.com/?url=http%3A%2F%2F198.51.100.42%2Fverify&data=abc"
    )
    assert sl.redirect_unwrapped is True
    assert sl.wrapper_host == "nam12.safelinks.protection.outlook.com"
    assert sl.normalized_host == "198.51.100.42"

    gen = canonicalize_url(
        "https://click.mail.example.org/track?dest=https%3A%2F%2Fdocs.python.org%2F3%2F"
    )
    assert gen.redirect_unwrapped is True
    assert gen.wrapper_host == "click.mail.example.org"
    assert gen.normalized_host == "docs.python.org"

    nested = canonicalize_url(
        "https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fevil-login.example.net%252Fauth"
    )
    assert nested.redirect_unwrapped is True
    assert nested.wrapper_host == "na01.safelinks.protection.outlook.com"
    assert nested.normalized_host == "evil-login.example.net"

    # Relative/non-URL query parameters must NOT be falsely unwrapped
    plain = canonicalize_url("https://example.org/search?redirect=/home&q=guardurl")
    assert plain.redirect_unwrapped is False
    assert plain.wrapper_host is None
    assert plain.normalized_host == "example.org"

    # 2. Fast-path /v1/scan & /v1/scan/batch score the unwrapped URL and return wrapper metadata
    settings = _test_settings()
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        hdr = _make_auth_header(settings, tenant_id=str(uuid.uuid4()), rate_limit_rpm=5000)

        wrapped_target = "https://paypal.verify-account-01.xyz/login/update?session=88412"
        wrapped_url = (
            "https://www.google.com/url?q="
            "https%3A%2F%2Fpaypal.verify-account-01.xyz%2Flogin%2Fupdate%3Fsession%3D88412"
        )
        direct_resp = client.post("/v1/scan", json={"url": wrapped_target}, headers=hdr)
        wrapped_resp = client.post("/v1/scan", json={"url": wrapped_url}, headers=hdr)
        assert direct_resp.status_code == 200
        assert wrapped_resp.status_code == 200

        direct_data = direct_resp.json()
        wrapped_data = wrapped_resp.json()
        assert wrapped_data["redirect_unwrapped"] is True
        assert wrapped_data["wrapper_host"] == "www.google.com"
        assert wrapped_data["normalized_host"] == "paypal.verify-account-01.xyz"
        assert wrapped_data["url_hash"] == direct_data["url_hash"]
        assert abs(wrapped_data["calibrated_prob"] - direct_data["calibrated_prob"]) < 1e-6

        batch_resp = client.post(
            "/v1/scan/batch",
            json={
                "urls": [
                    "https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fgithub.com%2Ffastapi%2Ffastapi",
                    "https://tracker.example.org/out?redirect=https%3A%2F%2Fmicrosoft-365-auth-confirm.top%2Fsignin",
                ]
            },
            headers=hdr,
        )
        assert batch_resp.status_code == 200
        rows = batch_resp.json()["results"]
        assert len(rows) == 2
        assert rows[0]["redirect_unwrapped"] is True
        assert rows[0]["wrapper_host"] == "na01.safelinks.protection.outlook.com"
        assert rows[0]["normalized_host"] == "github.com"
        assert rows[1]["redirect_unwrapped"] is True
        assert rows[1]["wrapper_host"] == "tracker.example.org"
        assert rows[1]["normalized_host"] == "microsoft-365-auth-confirm.top"


def test_yahoo_ru_redirect_unwrapping_and_trusted_domain_postprocessing() -> None:
    from app.normalize import canonicalize_url

    yahoo_redir = (
        "https://r.search.yahoo.com/_ylt=Awr9DW0m;_ylu=Y29sbwNncTEEcG9zAzEEdnRpZAMEc2VjA3Ny"
        "/RV=2/RE=1765700000/RO=10/RU=https%3a%2f%2fwww.amazon.in%2fs%3fk%3dlaptop"
        "/RK=2/RS=AbCdEfGhIjKlMnOpQrStUvWxYz-"
    )
    norm_y = canonicalize_url(yahoo_redir)
    assert norm_y.redirect_unwrapped is True
    assert norm_y.wrapper_host == "r.search.yahoo.com"
    assert norm_y.normalized_host == "www.amazon.in"
    assert norm_y.normalized_url == "https://www.amazon.in/s?k=laptop"

    settings = _test_settings()
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        hdr = _make_auth_header(settings, tenant_id=str(uuid.uuid4()), rate_limit_rpm=5000)

        for benign_url in (
            "https://yahoo.com",
            "https://www.google.com/search?q=paypal+account+help",
            "https://docs.python.org/3/library/urllib.parse.html",
            "https://github.com/fastapi/fastapi",
            "https://login.microsoftonline.com/",
            "https://www.bbc.com/news",
            "https://netflix.com/browse",
            "https://www.flipkart.com/search?q=iphone+15",
            "https://claude.ai/new",
            yahoo_redir,
        ):
            r = client.post("/v1/scan", json={"url": benign_url}, headers=hdr)
            assert r.status_code == 200
            d = r.json()
            assert d["verdict"] == "ALLOW", (benign_url, d)
            assert d["calibrated_prob"] <= 0.15, (benign_url, d)

        # Unknown websites outside verified lists are NEVER automatically forced to ALLOW/safe
        r_unk = client.post("/v1/scan", json={"url": "https://my-clean-startup.io/pricing"}, headers=hdr)
        assert r_unk.status_code == 200
        d_unk = r_unk.json()
        assert d_unk["trusted_root_domain"] is False

        # Alternative & direct SSRF targets targeting loopback / metadata / internal hosts MUST be BLOCKED
        for ssrf_url in (
            "http://2130706433/admin",
            "http://0x7f000001/admin",
            "http://0177.0.0.1/admin",
            "http://127.1/admin",
            "http://[::1]/admin",
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/",
        ):
            r_ssrf = client.post("/v1/scan", json={"url": ssrf_url}, headers=hdr)
            assert r_ssrf.status_code == 200, (ssrf_url, r_ssrf.text)
            d_ssrf = r_ssrf.json()
            assert d_ssrf["verdict"] == "BLOCK", (ssrf_url, d_ssrf)
            assert d_ssrf["unified_verdict"] == "BLOCKED", (ssrf_url, d_ssrf)
            assert d_ssrf["is_prohibited_internal"] is True, (ssrf_url, d_ssrf)
            assert d_ssrf["threat_risk_score"] == 100, (ssrf_url, d_ssrf)
            assert d_ssrf["cache_tier"] == "SSRF_GUARD", (ssrf_url, d_ssrf)
            assert d_ssrf["slow_path_dispatch"]["dispatched"] is False, (ssrf_url, d_ssrf)

        # Quick Scan alone NEVER certifies SAFE_TO_VISIT without Deep Verification checks
        assert d_unk["unified_verdict"] != "SAFE_TO_VISIT"
        assert d_unk["verification_coverage"] < 50

        for phish_url in (
            "https://amazon-login-verify.com",
            "http://evil.com/paypal/login",
            "http://paypal.verify-account-01.xyz/login/update?session=88412",
            "https://xn--pypal-4ve.com/login",
            "https://paypal-verify.vercel.app/login",
            "https://sites.google.com/view/paypal-login-verify",
        ):
            r = client.post("/v1/scan", json={"url": phish_url}, headers=hdr)
            assert r.status_code == 200
            d = r.json()
            assert d["verdict"] == "BLOCK", (phish_url, d)
            assert d["calibrated_prob"] >= 0.94, (phish_url, d)
            assert d["trusted_root_domain"] is False

        # Yahoo search redirect to unverified .live site unwraps cleanly and routes to slow-path review
        yahoo_epic = (
            "https://rd.search.yahoo.com/_ylt=A2RTZXUiOSJr0AIAUHHnHgx.;_ylu=Y29sbwNhcC1zb3V0/"
            "RV=2/RE=1798614562/RO=10/RU=https%3a%2f%2fwww.epic-sports.live%2f/RK=0/RS=CXxz"
        )
        r_epic = client.post("/v1/scan", json={"url": yahoo_epic}, headers=hdr)
        assert r_epic.status_code == 200
        d_epic = r_epic.json()
        assert d_epic["redirect_unwrapped"] is True
        assert d_epic["wrapper_host"] == "rd.search.yahoo.com"
        assert d_epic["normalized_host"] == "www.epic-sports.live"
        assert d_epic["verdict"] == "UNCERTAIN_SLOW_PATH", d_epic
        assert 0.30 <= d_epic["calibrated_prob"] < 0.70, d_epic


