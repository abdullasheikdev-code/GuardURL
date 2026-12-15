"""Minimal at-least-once Kafka consume loop with schema validation and DLQ routing."""

from __future__ import annotations

import json
import logging
import signal
from collections.abc import Callable
from typing import Any

from guardurl_schemas import validate_event

from .bus import Publisher

log = logging.getLogger("guardurl.worker")
Handler = Callable[[str, dict[str, Any]], None]


def run_consumer(
    *,
    bootstrap_servers: str,
    group_id: str,
    topics: list[str],
    handler: Handler,
    publisher: Publisher,
    tick: Callable[[], None] | None = None,
) -> None:
    from confluent_kafka import Consumer  # lazy

    consumer = Consumer(
        {
            "bootstrap.servers": bootstrap_servers,
            "group.id": group_id,
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
        }
    )
    consumer.subscribe(topics)
    running = True

    def _stop(*_: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    try:
        while running:
            msg = consumer.poll(1.0)
            if tick:
                tick()
            if msg is None:
                continue
            if msg.error():
                log.warning("kafka error: %s", msg.error())
                continue
            topic = msg.topic()
            payload: dict[str, Any] = {}
            try:
                payload = json.loads(msg.value())
                validate_event(topic, payload)
                handler(topic, payload)
            except Exception as exc:  # noqa: BLE001 - route every failure to the DLQ
                log.error("handler failed topic=%s error=%s", topic, exc.__class__.__name__)
                publisher.publish_dlq(topic, payload if isinstance(payload, dict) else {}, str(exc))
            consumer.commit(message=msg, asynchronous=False)
    finally:
        consumer.close()
