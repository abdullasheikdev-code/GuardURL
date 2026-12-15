"""Validated Kafka publishing + DLQ helpers shared by the slow-path services."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Protocol

from guardurl_schemas import validate_event


class Publisher(Protocol):
    def publish(self, topic: str, payload: dict[str, Any]) -> None: ...

    def publish_dlq(self, source_topic: str, payload: dict[str, Any], error: str) -> None: ...


def message_key(payload: dict[str, Any]) -> bytes:
    """Kafka key convention from docs/ARCHITECTURE.md: tenant_id + url_hash."""
    return f"{payload['tenant_id']}:{payload['url_hash']}".encode()


def build_dlq_payload(source_topic: str, payload: dict[str, Any], error: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    zero_uuid = "00000000-0000-0000-0000-000000000000"
    return {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": str(payload.get("tenant_id") or zero_uuid),
        "url_hash": str(payload.get("url_hash") or "0" * 64),
        "occurred_at": now,
        "trace_id": str(payload.get("trace_id") or f"dlq-{uuid.uuid4().hex[:12]}")[:128],
        "source_topic": source_topic,
        "original_payload": payload if isinstance(payload, dict) else {},
        "error": error[:1024] or "unknown error",
        "attempt_count": 1,
        "failed_at": now,
    }


class KafkaPublisher:
    def __init__(self, bootstrap_servers: str, client_id: str) -> None:
        from confluent_kafka import Producer  # lazy: keeps unit tests light

        self._producer = Producer(
            {
                "bootstrap.servers": bootstrap_servers,
                "client.id": client_id,
                "acks": "all",
                "enable.idempotence": True,
                "message.timeout.ms": 10000,
            }
        )

    def publish(self, topic: str, payload: dict[str, Any]) -> None:
        validate_event(topic, payload)  # never publish an invalid event
        self._producer.produce(topic, key=message_key(payload), value=json.dumps(payload).encode())
        self._producer.poll(0)

    def publish_dlq(self, source_topic: str, payload: dict[str, Any], error: str) -> None:
        dlq_topic = f"{source_topic}.dlq"
        envelope = build_dlq_payload(source_topic, payload, error)
        validate_event(dlq_topic, envelope)
        self._producer.produce(dlq_topic, key=message_key(envelope), value=json.dumps(envelope).encode())
        self._producer.poll(0)

    def flush(self, timeout: float = 5.0) -> None:
        self._producer.flush(timeout)


class InMemoryPublisher:
    """Test double that applies the same validation as the real publisher."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.dlq: list[tuple[str, dict[str, Any]]] = []

    def publish(self, topic: str, payload: dict[str, Any]) -> None:
        validate_event(topic, payload)
        self.events.append((topic, payload))

    def publish_dlq(self, source_topic: str, payload: dict[str, Any], error: str) -> None:
        envelope = build_dlq_payload(source_topic, payload, error)
        validate_event(f"{source_topic}.dlq", envelope)
        self.dlq.append((source_topic, envelope))
