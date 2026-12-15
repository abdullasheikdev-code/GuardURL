"""Integration tests for inference-service against live Phase 1 Redis, Postgres & Kafka."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg2
import pytest
import redis
from confluent_kafka import Consumer
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from guardurl_schemas import validate_event

pytestmark = pytest.mark.integration

ROOT_DIR = Path(__file__).resolve().parents[2]
INFERENCE_DIR = ROOT_DIR / "services" / "inference-service"
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


def _integration_settings() -> Settings:
    load_dotenv(ROOT_DIR / ".env", override=False)
    return Settings()


def test_live_api_key_auth_redis_bloom_and_kafka_pipeline() -> None:
    cfg = _integration_settings()
    if not cfg.postgres_password or not cfg.redis_password:
        pytest.skip("Requires .env configured with running Phase 1 Compose stack")

    raw_key = f"gurl_live_it_{secrets.token_urlsafe(24)}"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    key_prefix = raw_key[:14]

    conn = psycopg2.connect(
        host=cfg.postgres_host,
        port=cfg.postgres_port,
        dbname=cfg.postgres_db,
        user=cfg.postgres_user,
        password=cfg.postgres_password,
        connect_timeout=3,
    )
    redis_sync = redis.Redis.from_url(cfg.redis_url, decode_responses=True)
    test_tenant_id: str | None = None
    key_id: str | None = None
    created_hashes: list[str] = []

    try:
        assert redis_sync.ping() is True
        with conn:
            with conn.cursor() as cur:
                slug = f"it-phase3-{uuid.uuid4().hex[:8]}"
                cur.execute(
                    """
                    INSERT INTO tenants (name, slug, plan_tier, is_active)
                    VALUES (%s, %s, 'pro', true)
                    RETURNING id::text;
                    """,
                    ("Phase 3 Integration Tenant", slug),
                )
                test_tenant_id = str(cur.fetchone()[0])
                cur.execute("SELECT set_config('app.tenant_id', %s, true);", (test_tenant_id,))
                cur.execute(
                    """
                    INSERT INTO api_keys (tenant_id, key_prefix, key_hash, scopes, rate_limit_rpm, expires_at)
                    VALUES (%s, %s, %s, %s, 600, %s)
                    RETURNING id::text;
                    """,
                    (
                        test_tenant_id,
                        key_prefix,
                        key_hash,
                        ["scan:read", "scan:write", "policy:read", "policy:write"],
                        datetime.now(timezone.utc) + timedelta(hours=1),
                    ),
                )
                key_id = str(cur.fetchone()[0])

        app = create_app(settings_override=cfg)
        with TestClient(app) as client:
            # 1. Exchange SHA-256 X-API-Key for signed JWT
            sess = client.post("/v1/auth/session", json={}, headers={"X-API-Key": raw_key})
            assert sess.status_code == 200
            token = sess.json()["access_token"]
            assert sess.json()["principal"]["tenant_id"] == test_tenant_id
            bearer_hdr = {"Authorization": f"Bearer {token}"}

            # 2. Scan a fresh uncertain URL -> ONNX_COMPUTE + Redis cache write + Kafka event
            probe_url = f"https://it-{uuid.uuid4().hex[:8]}.vercel.app/account/verify"
            r1 = client.post("/v1/scan", json={"url": probe_url}, headers=bearer_hdr)
            assert r1.status_code == 200
            d1 = r1.json()
            created_hashes.append(d1["url_hash"])
            assert d1["redis_available"] is True
            assert d1["cache_tier"] == "ONNX_COMPUTE"
            assert d1["latency_ms"]["total"] < 25.0

            # 3. Immediate re-scan -> real Redis hit
            r2 = client.post("/v1/scan", json={"url": probe_url}, headers={"X-API-Key": raw_key})
            assert r2.status_code == 200
            d2 = r2.json()
            assert d2["cache_tier"] == "REDIS_HIT"
            assert d2["latency_ms"]["total"] < 25.0

            # 4. Consume published url.scan.requested message from real Kafka KRaft
            event_id = d1["slow_path_dispatch"]["event_id"]
            assert event_id is not None
            consumer = Consumer(
                {
                    "bootstrap.servers": cfg.kafka_bootstrap,
                    "group.id": f"guardurl-it-p3-{uuid.uuid4().hex[:8]}",
                    "auto.offset.reset": "earliest",
                    "enable.auto.commit": False,
                }
            )
            try:
                consumer.subscribe(["url.scan.requested"])
                matched: dict[str, Any] | None = None
                for _ in range(60):
                    msg = consumer.poll(0.25)
                    if msg is None or msg.error():
                        continue
                    decoded = json.loads(msg.value().decode("utf-8"))
                    if decoded.get("event_id") == event_id:
                        matched = decoded
                        assert msg.key().decode("utf-8") == f"{test_tenant_id}:{d1['url_hash']}"
                        validate_event("url.scan.requested", decoded)
                        break
                assert matched is not None
            finally:
                consumer.close()
    finally:
        for h in created_hashes:
            redis_sync.delete(f"verdict:{h}")
        redis_sync.delete(f"auth:apikey:{key_hash}")
        if test_tenant_id:
            redis_sync.delete(f"rl:{test_tenant_id}:{key_prefix}")
        redis_sync.close()
        with conn:
            with conn.cursor() as cur:
                if key_id and test_tenant_id:
                    cur.execute("DELETE FROM api_keys WHERE id = %s;", (key_id,))
                if test_tenant_id:
                    cur.execute("DELETE FROM tenants WHERE id = %s;", (test_tenant_id,))
        conn.close()
