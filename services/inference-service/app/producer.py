"""Non-blocking Kafka producer for url.scan.requested with schema validation & DLQ routing."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from confluent_kafka import KafkaError, KafkaException, Producer
from guardurl_schemas import validate_event

from .logging_json import sanitize_url_for_log
from .model import KafkaVerdict


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    """Outcome of async slow-path event enqueue."""

    dispatched: bool
    event_id: str | None
    topic: str
    event_preview: dict[str, Any] | None
    error: str | None = None


class SlowPathKafkaProducer:
    """Async/non-blocking Kafka publisher validating UrlScanRequestedEvent before enqueue."""

    def __init__(
        self,
        *,
        bootstrap_servers: str,
        topic: str = "url.scan.requested",
        dlq_topic: str = "url.scan.requested.dlq",
        enabled: bool = True,
        logger: logging.Logger | None = None,
    ) -> None:
        self._bootstrap = bootstrap_servers
        self._topic = topic
        self._dlq_topic = dlq_topic
        self._enabled = enabled
        self._logger = logger or logging.getLogger("guardurl.inference.kafka")
        self._producer: Producer | None = None
        self._poll_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

        self.queued_count = 0
        self.delivered_count = 0
        self.dlq_count = 0
        self.error_count = 0
        self._connected = False

    @property
    def is_ready(self) -> bool:
        return (not self._enabled) or (self._producer is not None)

    def start(self) -> None:
        if not self._enabled:
            return
        self._producer = Producer(
            {
                "bootstrap.servers": self._bootstrap,
                "client.id": "guardurl-inference-service",
                "acks": "1",
                "linger.ms": 5,
                "queue.buffering.max.messages": 100000,
                "message.timeout.ms": 5000,
                "socket.timeout.ms": 3000,
            }
        )
        self._stop_event.clear()
        self._poll_task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        self._stop_event.set()
        if self._poll_task is not None:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except asyncio.CancelledError:
                pass
            self._poll_task = None
        if self._producer is not None:
            await asyncio.to_thread(self._producer.flush, 2.0)
            self._producer = None

    async def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._producer is not None:
                self._producer.poll(0.0)
            await asyncio.sleep(0.05)

    def _on_delivery(self, err: KafkaError | None, msg: Any) -> None:
        if err is None:
            self.delivered_count += 1
            self._connected = True
            return
        self.error_count += 1
        self._connected = False
        try:
            raw_val = msg.value()
            decoded = json.loads(raw_val.decode("utf-8")) if raw_val else {}
        except Exception:
            decoded = {}
        self._emit_dlq_sync(
            original_payload=decoded if isinstance(decoded, dict) else {"raw": "unparseable"},
            error_reason=f"Kafka delivery failed: {err}",
        )

    def _emit_dlq_sync(self, *, original_payload: dict[str, Any], error_reason: str) -> None:
        if self._producer is None:
            return
        tenant_id = str(original_payload.get("tenant_id") or uuid.UUID(int=0))
        url_hash = str(original_payload.get("url_hash") or ("0" * 64))
        trace_id = str(original_payload.get("trace_id") or f"dlq-{uuid.uuid4().hex[:12]}")
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        dlq_payload = {
            "schema_version": "1.0.0",
            "event_id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "url_hash": url_hash,
            "occurred_at": now_iso,
            "trace_id": trace_id,
            "source_topic": self._topic,
            "original_payload": original_payload,
            "error": error_reason[:1024],
            "attempt_count": 1,
            "failed_at": now_iso,
        }
        try:
            validate_event(self._dlq_topic, dlq_payload)
            key = f"{tenant_id}:{url_hash}".encode()
            self._producer.produce(
                topic=self._dlq_topic,
                key=key,
                value=json.dumps(dlq_payload, separators=(",", ":")).encode("utf-8"),
            )
            self.dlq_count += 1
        except Exception:
            self.error_count += 1

    def enqueue_scan_requested(
        self,
        *,
        tenant_id: str,
        scan_id: str,
        trace_id: str,
        raw_url: str,
        normalized_host: str,
        url_hash: str,
        verdict: KafkaVerdict,
        risk_score: float,
        lexical_features: dict[str, float],
    ) -> DispatchOutcome:
        """Validate against guardurl_schemas and enqueue to url.scan.requested without blocking."""
        event_id = str(uuid.uuid4())
        occurred_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        safe_url = sanitize_url_for_log(raw_url)
        payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "event_id": event_id,
            "tenant_id": tenant_id,
            "url_hash": url_hash,
            "occurred_at": occurred_at,
            "trace_id": trace_id,
            "scan_id": scan_id,
            "raw_url": safe_url,
            "normalized_host": normalized_host,
            "verdict": verdict,
            "risk_score": round(float(risk_score), 6),
            "scan_stage": "FAST_PATH",
            "lexical_features": lexical_features,
        }
        validate_event(self._topic, payload)

        if not self._enabled or self._producer is None:
            return DispatchOutcome(
                dispatched=False,
                event_id=event_id,
                topic=self._topic,
                event_preview=payload,
                error="kafka_disabled" if not self._enabled else "producer_uninitialized",
            )

        key = f"{tenant_id}:{url_hash}".encode()
        encoded_val = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            self._producer.produce(
                topic=self._topic,
                key=key,
                value=encoded_val,
                on_delivery=self._on_delivery,
            )
            self._producer.poll(0.0)
            self.queued_count += 1
            return DispatchOutcome(
                dispatched=True,
                event_id=event_id,
                topic=self._topic,
                event_preview=payload,
            )
        except (BufferError, KafkaException) as exc:
            self.error_count += 1
            self._emit_dlq_sync(original_payload=payload, error_reason=str(exc))
            self._logger.warning(
                "Kafka enqueue failed; routed payload to DLQ",
                extra={"extra_fields": {"url_hash": url_hash, "topic": self._dlq_topic}},
            )
            return DispatchOutcome(
                dispatched=False,
                event_id=event_id,
                topic=self._topic,
                event_preview=payload,
                error=str(exc),
            )
