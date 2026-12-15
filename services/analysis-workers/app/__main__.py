"""Entry point: ``python -m app`` (run from services/analysis-workers).

Environment: KAFKA_BOOTSTRAP, POSTGRES_* (see .env.example). The writer calls
``ensure_scan_reports_partitions()`` on startup (ADR 008).
"""

from __future__ import annotations

import logging
import os

import psycopg2

from .bus import KafkaPublisher
from .explain import load_attributor
from .runtime import run_consumer
from .worker import CONSUMED_TOPICS, SlowPathWorker
from .writer import ScanReportWriter


def _connect() -> psycopg2.extensions.connection:
    return psycopg2.connect(
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("POSTGRES_PORT", "5433")),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5,
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format='{"level":"%(levelname)s","msg":"%(message)s"}')
    bootstrap = os.environ.get("KAFKA_BOOTSTRAP", "127.0.0.1:9092")
    writer = ScanReportWriter(_connect)
    writer.ensure_partitions()
    publisher = KafkaPublisher(bootstrap, "guardurl-analysis-workers")
    attributor = load_attributor()
    worker = SlowPathWorker(publisher=publisher, writer=writer, explain=attributor.explain)
    run_consumer(
        bootstrap_servers=bootstrap,
        group_id="guardurl-analysis-workers",
        topics=CONSUMED_TOPICS,
        handler=worker.handle,
        publisher=publisher,
        tick=worker.flush_stale,
    )
    publisher.flush()


if __name__ == "__main__":
    main()
