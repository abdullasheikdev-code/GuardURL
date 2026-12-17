"""Async Redis Stack integration for RedisBloom, global verdict cache, and tenant policies."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Literal

import redis.asyncio as aioredis
from redis.exceptions import RedisError, ResponseError

from .model import FastVerdict, KafkaVerdict

PolicyAction = Literal["ALLOW", "BLOCK"]
CacheTier = Literal["BLOOM_HIT", "REDIS_HIT", "ONNX_COMPUTE", "SSRF_GUARD"]


@dataclass(frozen=True, slots=True)
class FastPathLookupResult:
    """Result of single-pipeline RedisBloom + global verdict cache + tenant policy lookup."""

    bloom_hit: bool
    cached_verdict: dict[str, Any] | None
    tenant_policy_action: PolicyAction | None
    tenant_policy_match: str | None
    redis_available: bool
    bloom_available: bool
    lookup_ms: float


def _policy_hash_key(tenant_id: str) -> str:
    return f"tenant_policy:{tenant_id}:lists"


def global_verdict_key(url_hash: str) -> str:
    """Architecture-defined global verdict Redis cache key (ADR-007)."""
    return f"verdict:{url_hash}"


def apply_tenant_policy_override(
    *,
    global_verdict: FastVerdict,
    tenant_action: PolicyAction | None,
) -> tuple[FastVerdict, KafkaVerdict, str | None]:
    """Apply tenant-scoped allow/block override AFTER global cache lookup (ADR-007)."""
    if tenant_action == "BLOCK":
        return "BLOCK", "PHISHING", "TENANT_BLOCKLIST"
    if tenant_action == "ALLOW":
        return "ALLOW", "BENIGN", "TENANT_ALLOWLIST"
    if global_verdict == "BLOCK":
        return "BLOCK", "PHISHING", None
    if global_verdict == "ALLOW":
        return "ALLOW", "BENIGN", None
    return "UNCERTAIN_SLOW_PATH", "SUSPICIOUS", None


class RedisFastPathCache:
    """Async Redis Stack client handling Bloom pre-checks, verdict caching, and tenant policies."""

    def __init__(
        self,
        *,
        redis_url: str,
        bloom_key: str,
        socket_timeout_ms: int = 80,
        connect_timeout_ms: int = 200,
        ttl_allow: int = 3600,
        ttl_uncertain: int = 120,
        ttl_block: int = 86400,
    ) -> None:
        self._redis_url = redis_url
        self._bloom_key = bloom_key
        self._ttl_allow = ttl_allow
        self._ttl_uncertain = ttl_uncertain
        self._ttl_block = ttl_block
        self._client: aioredis.Redis = aioredis.from_url(
            redis_url,
            decode_responses=True,
            socket_timeout=socket_timeout_ms / 1000.0,
            socket_connect_timeout=connect_timeout_ms / 1000.0,
            health_check_interval=15,
        )
        self._bloom_supported = True
        self._fallback_policies: dict[str, dict[str, str]] = {}
        self._circuit_open_until = 0.0

    def is_circuit_open(self) -> bool:
        """Return True while Redis failure backoff circuit is open."""
        return time.monotonic() < self._circuit_open_until

    def trip_circuit(self, backoff_seconds: float = 10.0) -> None:
        """Open Redis circuit briefly on TCP refusal/timeout to protect <25ms p99 SLA."""
        self._circuit_open_until = time.monotonic() + backoff_seconds

    @property
    def client(self) -> aioredis.Redis:
        return self._client

    async def ping_status(self) -> tuple[bool, bool]:
        """Return (redis_reachable, bloom_module_available)."""
        if self.is_circuit_open():
            return False, False
        try:
            ok = bool(await self._client.ping())
            if not ok:
                self.trip_circuit()
                return False, False
            self._circuit_open_until = 0.0
            if self._bloom_supported:
                try:
                    await self._client.execute_command("BF.EXISTS", self._bloom_key, "__health__")
                    return True, True
                except ResponseError as exc:
                    if "unknown command" in str(exc).lower():
                        self._bloom_supported = False
                        return True, False
                    return True, True
            return True, False
        except (RedisError, OSError):
            self.trip_circuit()
            return False, False

    async def close(self) -> None:
        await self._client.aclose()

    async def pipeline_lookup(
        self,
        *,
        tenant_id: str,
        normalized_url: str,
        normalized_host: str,
        url_hash: str,
    ) -> FastPathLookupResult:
        """Execute Bloom check, global verdict lookup, and tenant policy fetch in 1 round-trip."""
        t0 = time.perf_counter()
        if self.is_circuit_open():
            return self._fallback_lookup(tenant_id, normalized_host, url_hash, t0)
        policy_key = _policy_hash_key(tenant_id)
        verdict_key = global_verdict_key(url_hash)
        try:
            async with self._client.pipeline(transaction=False) as pipe:
                if self._bloom_supported:
                    pipe.execute_command("BF.EXISTS", self._bloom_key, normalized_url)
                pipe.get(verdict_key)
                pipe.hmget(policy_key, [f"url:{url_hash}", f"host:{normalized_host}"])
                responses = await pipe.execute()

            idx = 0
            bloom_hit = False
            if self._bloom_supported:
                raw_bloom = responses[idx]
                idx += 1
                if isinstance(raw_bloom, ResponseError):
                    if "unknown command" in str(raw_bloom).lower():
                        self._bloom_supported = False
                else:
                    bloom_hit = bool(int(raw_bloom or 0))

            raw_cached = responses[idx]
            idx += 1
            cached_dict: dict[str, Any] | None = None
            if isinstance(raw_cached, str) and raw_cached:
                try:
                    decoded = json.loads(raw_cached)
                    if isinstance(decoded, dict):
                        cached_dict = decoded
                except json.JSONDecodeError:
                    cached_dict = None

            policy_pair = responses[idx]
            action: PolicyAction | None = None
            match_scope: str | None = None
            if isinstance(policy_pair, list) and len(policy_pair) == 2:
                url_rule, host_rule = policy_pair
                if url_rule in {"ALLOW", "BLOCK"}:
                    action = url_rule
                    match_scope = f"url:{url_hash}"
                elif host_rule in {"ALLOW", "BLOCK"}:
                    action = host_rule
                    match_scope = f"host:{normalized_host}"

            return FastPathLookupResult(
                bloom_hit=bloom_hit,
                cached_verdict=cached_dict,
                tenant_policy_action=action,
                tenant_policy_match=match_scope,
                redis_available=True,
                bloom_available=self._bloom_supported,
                lookup_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            )
        except ResponseError as exc:
            if "unknown command" in str(exc).lower():
                self._bloom_supported = False
            return self._fallback_lookup(tenant_id, normalized_host, url_hash, t0)
        except (RedisError, OSError):
            self.trip_circuit()
            return self._fallback_lookup(tenant_id, normalized_host, url_hash, t0)

    def _fallback_lookup(
        self, tenant_id: str, normalized_host: str, url_hash: str, t0: float
    ) -> FastPathLookupResult:
        tenant_map = self._fallback_policies.get(tenant_id, {})
        url_rule = tenant_map.get(f"url:{url_hash}")
        host_rule = tenant_map.get(f"host:{normalized_host}")
        action: PolicyAction | None = None
        match_scope: str | None = None
        if url_rule in {"ALLOW", "BLOCK"}:
            action = url_rule  # type: ignore[assignment]
            match_scope = f"url:{url_hash}"
        elif host_rule in {"ALLOW", "BLOCK"}:
            action = host_rule  # type: ignore[assignment]
            match_scope = f"host:{normalized_host}"
        return FastPathLookupResult(
            bloom_hit=False,
            cached_verdict=None,
            tenant_policy_action=action,
            tenant_policy_match=match_scope,
            redis_available=False,
            bloom_available=False,
            lookup_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    def ttl_for_verdict(self, base_verdict: FastVerdict) -> int:
        if base_verdict == "BLOCK":
            return self._ttl_block
        if base_verdict == "ALLOW":
            return self._ttl_allow
        return self._ttl_uncertain

    async def write_global_verdict(
        self,
        *,
        url_hash: str,
        normalized_host: str,
        base_verdict: FastVerdict,
        calibrated_prob: float,
        raw_onnx_prob: float,
        model_version: str | int,
        lexical_features: dict[str, float],
    ) -> bool:
        """Persist global normalized verdict JSON to Redis (never tenant-specific state)."""
        payload = {
            "url_hash": url_hash,
            "normalized_host": normalized_host,
            "base_verdict": base_verdict,
            "calibrated_prob": calibrated_prob,
            "raw_onnx_prob": raw_onnx_prob,
            "model_version": model_version,
            "lexical_features": lexical_features,
            "cached_at_epoch": round(time.time(), 3),
        }
        if self.is_circuit_open():
            return False
        ttl = self.ttl_for_verdict(base_verdict)
        try:
            await self._client.setex(
                global_verdict_key(url_hash),
                ttl,
                json.dumps(payload, separators=(",", ":")),
            )
            return True
        except (RedisError, OSError):
            self.trip_circuit()
            return False

    async def add_known_bad_bloom(self, normalized_url: str) -> bool:
        """Insert normalized URL into RedisBloom known-bad filter (`bf:known_bad_urls`)."""
        if self.is_circuit_open():
            return False
        try:
            await self._client.execute_command("BF.ADD", self._bloom_key, normalized_url)
            return True
        except (RedisError, OSError):
            self.trip_circuit()
            return False

    async def list_tenant_policies(self, tenant_id: str) -> dict[str, str]:
        """List allow/block entries scoped strictly to the authenticated tenant_id."""
        if self.is_circuit_open():
            return dict(sorted(self._fallback_policies.get(tenant_id, {}).items()))
        try:
            items = await self._client.hgetall(_policy_hash_key(tenant_id))
            return dict(sorted(items.items()))
        except (RedisError, OSError):
            self.trip_circuit()
            return dict(sorted(self._fallback_policies.get(tenant_id, {}).items()))

    async def upsert_tenant_policy(
        self,
        *,
        tenant_id: str,
        target_type: Literal["host", "url_hash"],
        target_value: str,
        action: PolicyAction,
    ) -> str:
        """Store tenant-specific ALLOW/BLOCK override isolated to tenant_policy:{tenant_id}:lists."""
        field = f"{target_type}:{target_value.strip().lower()}"
        if self.is_circuit_open():
            self._fallback_policies.setdefault(tenant_id, {})[field] = action
            return field
        try:
            await self._client.hset(_policy_hash_key(tenant_id), field, action)
        except (RedisError, OSError):
            self.trip_circuit()
            self._fallback_policies.setdefault(tenant_id, {})[field] = action
        return field

    async def delete_tenant_policy(self, *, tenant_id: str, field_key: str) -> bool:
        """Delete a tenant policy rule by exact field key (e.g. host:example.com)."""
        if self.is_circuit_open():
            tenant_map = self._fallback_policies.get(tenant_id, {})
            return tenant_map.pop(field_key, None) is not None
        try:
            removed = await self._client.hdel(_policy_hash_key(tenant_id), field_key)
            return bool(int(removed or 0))
        except (RedisError, OSError):
            self.trip_circuit()
            tenant_map = self._fallback_policies.get(tenant_id, {})
            return tenant_map.pop(field_key, None) is not None
