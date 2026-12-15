"""Integration tests against the running Phase 1 Docker Compose stack."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from guardurl_schemas import validate_event
from pydantic import ValidationError

pytestmark = pytest.mark.integration

INIT_DB_PATH = Path(__file__).resolve().parents[2] / "infra" / "docker" / "init-db.sql"


def _load_env() -> None:
    from dotenv import load_dotenv

    load_dotenv(override=False)


def _pg_connect(dbname: str | None = None, autocommit: bool = False) -> Any:
    import psycopg2

    _load_env()
    conn = psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5434")),
        dbname=dbname or os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
    )
    conn.autocommit = autocommit
    return conn


def test_db_schema_idempotent_on_empty_database() -> None:
    temp_db = f"guardurl_test_{uuid.uuid4().hex[:8]}"
    init_sql = INIT_DB_PATH.read_text(encoding="utf-8")

    admin_conn = _pg_connect(autocommit=True)
    try:
        with admin_conn.cursor() as cur:
            cur.execute(f'CREATE DATABASE "{temp_db}";')

        test_conn = _pg_connect(dbname=temp_db, autocommit=True)
        try:
            with test_conn.cursor() as cur:
                # Apply twice on a clean empty database to prove idempotency
                cur.execute(init_sql)
                cur.execute(init_sql)
                cur.execute(
                    """
                    SELECT tablename
                    FROM pg_tables
                    WHERE schemaname = 'public'
                      AND tablename IN (
                        'tenants',
                        'users',
                        'api_keys',
                        'scan_reports',
                        'feedback_labels',
                        'brand_embeddings',
                        'audit_logs'
                      );
                    """
                )
                tables = {row[0] for row in cur.fetchall()}
                assert tables == {
                    "tenants",
                    "users",
                    "api_keys",
                    "scan_reports",
                    "feedback_labels",
                    "brand_embeddings",
                    "audit_logs",
                }
        finally:
            test_conn.close()
    finally:
        with admin_conn.cursor() as cur:
            cur.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s AND pid <> pg_backend_pid();
                """,
                (temp_db,),
            )
            cur.execute(f'DROP DATABASE IF EXISTS "{temp_db}";')
        admin_conn.close()


def test_db_rls_blocks_cross_tenant_queries_and_rejects_invalid_enums() -> None:
    import psycopg2.errors

    conn = _pg_connect()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tenants (name, slug, plan_tier)
                    VALUES (%s, %s, 'pro')
                    RETURNING id;
                    """,
                    ("Tenant A", f"tenant-a-{uuid.uuid4().hex[:6]}"),
                )
                tenant_a = str(cur.fetchone()[0])

                cur.execute(
                    """
                    INSERT INTO tenants (name, slug, plan_tier)
                    VALUES (%s, %s, 'free')
                    RETURNING id;
                    """,
                    ("Tenant B", f"tenant-b-{uuid.uuid4().hex[:6]}"),
                )
                tenant_b = str(cur.fetchone()[0])

                cur.execute("SELECT set_config('app.tenant_id', %s, true);", (tenant_a,))
                cur.execute(
                    """
                    INSERT INTO users (tenant_id, email, password_hash, role)
                    VALUES (%s, 'analyst@a.test', 'argon2-placeholder', 'ANALYST')
                    RETURNING id;
                    """,
                    (tenant_a,),
                )
                user_a = str(cur.fetchone()[0])

                url_hash = "b" * 64
                cur.execute(
                    """
                    INSERT INTO scan_reports (
                        tenant_id,
                        url_hash,
                        raw_url,
                        normalized_host,
                        verdict,
                        risk_score,
                        scan_stage
                    )
                    VALUES (
                        %s, %s, 'https://a.example/login', 'a.example', 'PHISHING', 0.91, 'FINAL'
                    )
                    RETURNING id;
                    """,
                    (tenant_a, url_hash),
                )
                scan_a = str(cur.fetchone()[0])

                # Invalid enum CHECK constraint check using SAVEPOINT
                cur.execute("SAVEPOINT chk_test;")
                with pytest.raises(psycopg2.errors.CheckViolation):
                    cur.execute(
                        """
                        INSERT INTO scan_reports (
                            tenant_id,
                            url_hash,
                            raw_url,
                            normalized_host,
                            verdict,
                            risk_score,
                            scan_stage
                        )
                        VALUES (
                            %s, %s, 'https://a.example', 'a.example', 'INVALID_ENUM', 0.5, 'FINAL'
                        );
                        """,
                        (tenant_a, url_hash),
                    )
                cur.execute("ROLLBACK TO SAVEPOINT chk_test;")

                # Switch to non-superuser application role to verify RLS enforcement
                cur.execute("SET LOCAL ROLE guardurl_app;")

                cur.execute("SELECT set_config('app.tenant_id', %s, true);", (tenant_b,))
                cur.execute("SELECT id FROM scan_reports WHERE id = %s;", (scan_a,))
                assert cur.fetchall() == []
                cur.execute("SELECT id FROM users WHERE id = %s;", (user_a,))
                assert cur.fetchall() == []

                cur.execute("SELECT set_config('app.tenant_id', '', true);")
                cur.execute("SELECT id FROM scan_reports WHERE id = %s;", (scan_a,))
                assert cur.fetchall() == []

                cur.execute("SELECT set_config('app.tenant_id', %s, true);", (tenant_a,))
                cur.execute("SELECT id FROM scan_reports WHERE id = %s;", (scan_a,))
                assert [str(r[0]) for r in cur.fetchall()] == [scan_a]

                # Roll back entire test transaction so no test rows persist
                raise RuntimeError("cleanup_rollback")
    except RuntimeError as exc:
        if str(exc) != "cleanup_rollback":
            raise
    finally:
        conn.close()


def _redis_url() -> str:
    if os.getenv("REDIS_HOST") or os.getenv("REDIS_PORT") or os.getenv("REDIS_PASSWORD"):
        host = os.getenv("REDIS_HOST", "127.0.0.1")
        port = os.getenv("REDIS_PORT", "6380")
        password = os.getenv("REDIS_PASSWORD", "")
        auth = f":{password}@" if password else ""
        return f"redis://{auth}{host}:{port}/0"
    return os.environ["REDIS_URL"]


def _minio_endpoint() -> str:
    if os.getenv("MINIO_HOST") or os.getenv("MINIO_API_PORT"):
        host = os.getenv("MINIO_HOST", "127.0.0.1")
        port = os.getenv("MINIO_API_PORT", "9000")
        return f"http://{host}:{port}"
    return os.environ["MINIO_ENDPOINT"]


def _kafka_bootstrap() -> str:
    if os.getenv("KAFKA_HOST") or os.getenv("KAFKA_PORT"):
        host = os.getenv("KAFKA_HOST", "127.0.0.1")
        port = os.getenv("KAFKA_PORT", "9092")
        return f"{host}:{port}"
    return os.environ["KAFKA_BOOTSTRAP"]


def test_redis_bloom_and_minio_bucket_ready() -> None:
    import boto3
    import redis

    _load_env()
    redis_client = redis.Redis.from_url(_redis_url(), decode_responses=True)
    assert redis_client.ping() is True

    test_filter = f"test:bf:phase1:{uuid.uuid4().hex[:8]}"
    try:
        assert int(redis_client.execute_command("BF.ADD", test_filter, "https://phish.test")) == 1
        assert (
            int(redis_client.execute_command("BF.EXISTS", test_filter, "https://phish.test")) == 1
        )
        assert int(redis_client.execute_command("BF.EXISTS", test_filter, "https://safe.test")) == 0
    finally:
        redis_client.delete(test_filter)

    s3 = boto3.client(
        "s3",
        endpoint_url=_minio_endpoint(),
        aws_access_key_id=os.environ["MINIO_ACCESS_KEY"],
        aws_secret_access_key=os.environ["MINIO_SECRET_KEY"],
        region_name="us-east-1",
    )
    bucket = os.environ["MINIO_BUCKET"]
    head = s3.head_bucket(Bucket=bucket)
    assert head["ResponseMetadata"]["HTTPStatusCode"] == 200


def test_kafka_produce_consume_all_topics_and_reject_invalid() -> None:
    from confluent_kafka import Consumer, Producer

    _load_env()
    bootstrap = _kafka_bootstrap()
    tenant_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    url_hash = "c" * 64
    key = f"{tenant_id}:{url_hash}"
    occurred_at = "2026-12-09T10:15:00Z"

    base: dict[str, Any] = {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "url_hash": url_hash,
        "occurred_at": occurred_at,
        "trace_id": f"trace-{uuid.uuid4().hex[:8]}",
    }

    topic_events: dict[str, dict[str, Any]] = {
        "url.scan.requested": {
            **base,
            "event_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "raw_url": "https://integration.test/login",
            "normalized_host": "integration.test",
            "verdict": "SUSPICIOUS",
            "risk_score": 0.45,
            "scan_stage": "FAST_PATH",
            "lexical_features": {"url_length": 30},
        },
        "url.enrichment.completed": {
            **base,
            "event_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "raw_url": "https://integration.test/login",
            "normalized_host": "integration.test",
            "scan_stage": "ENRICHMENT",
            "enrichment_data": {"whois_age_days": 5},
            "shap_explanation": {"top_features": []},
        },
        "url.sandbox.completed": {
            **base,
            "event_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "raw_url": "https://integration.test/login",
            "normalized_host": "integration.test",
            "scan_stage": "SANDBOX",
            "screenshot_s3_key": f"screenshots/{tenant_id}/{scan_id}.png",
            "dom_s3_key": None,
            "http_status": 200,
        },
        "url.verdict.final": {
            **base,
            "event_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "raw_url": "https://integration.test/login",
            "normalized_host": "integration.test",
            "verdict": "PHISHING",
            "risk_score": 0.88,
            "scan_stage": "FINAL",
            "lexical_features": {"url_length": 30},
            "enrichment_data": {"whois_age_days": 5},
            "shap_explanation": {"top_features": []},
            "screenshot_s3_key": f"screenshots/{tenant_id}/{scan_id}.png",
            "matched_brand": None,
        },
        "feedback.labels": {
            **base,
            "event_id": str(uuid.uuid4()),
            "feedback_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "analyst_id": str(uuid.uuid4()),
            "true_label": "PHISHING",
            "notes": "Integration smoke test",
            "exported_for_training": False,
        },
        "url.scan.requested.dlq": {
            **base,
            "event_id": str(uuid.uuid4()),
            "source_topic": "url.scan.requested",
            "original_payload": {"scan_id": scan_id},
            "error": "Simulated integration DLQ error",
            "attempt_count": 1,
            "failed_at": occurred_at,
        },
    }

    # Invalid event MUST be rejected before publishing
    invalid_payload = {**topic_events["url.scan.requested"], "risk_score": 1.99}
    with pytest.raises((ValidationError, Exception)):
        validate_event("url.scan.requested", invalid_payload)

    producer = Producer({"bootstrap.servers": bootstrap})
    for topic, payload in topic_events.items():
        validate_event(topic, payload)
        producer.produce(
            topic=topic,
            key=key.encode("utf-8"),
            value=json.dumps(payload).encode("utf-8"),
        )
    assert producer.flush(timeout=10) == 0

    consumer = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": f"guardurl-it-{uuid.uuid4().hex[:8]}",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
    )
    try:
        consumer.subscribe(list(topic_events.keys()))
        found: dict[str, dict[str, Any]] = {}
        expected_ids = {t: p["event_id"] for t, p in topic_events.items()}

        for _ in range(80):
            if len(found) == len(topic_events):
                break
            msg = consumer.poll(timeout=0.5)
            if msg is None or msg.error():
                continue
            topic = msg.topic()
            decoded = json.loads(msg.value().decode("utf-8"))
            if topic in expected_ids and decoded.get("event_id") == expected_ids[topic]:
                assert msg.key().decode("utf-8") == key
                validate_event(topic, decoded)
                found[topic] = decoded

        assert set(found.keys()) == set(topic_events.keys())
    finally:
        consumer.close()
