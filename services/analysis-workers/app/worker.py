"""analysis-workers: enrichment + SHAP, aggregator, and Postgres writer handlers.

Consumes: url.scan.requested, url.sandbox.completed, url.vision.completed
Produces: url.enrichment.completed, url.verdict.final
Persists: scan_reports (via ScanReportWriter) for every final verdict.
"""

from __future__ import annotations

import inspect
import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from guardurl_schemas import validate_event

from .aggregator import AggregationStore, ScanContext, build_final_event
from .bus import Publisher
from .enrichment import build_enrichment
from .writer import ScanReportWriter

log = logging.getLogger("guardurl.worker")

TOPIC_SCAN = "url.scan.requested"
TOPIC_ENRICHMENT = "url.enrichment.completed"
TOPIC_SANDBOX = "url.sandbox.completed"
TOPIC_VISION = "url.vision.completed"
TOPIC_FINAL = "url.verdict.final"
CONSUMED_TOPICS = [TOPIC_SCAN, TOPIC_SANDBOX, TOPIC_VISION]


class SlowPathWorker:
    def __init__(
        self,
        *,
        publisher: Publisher,
        writer: ScanReportWriter | None,
        explain: Callable[[dict[str, float]], dict[str, Any]],
        enrich: Callable[[str], dict[str, Any]] = build_enrichment,
        store: AggregationStore | None = None,
    ) -> None:
        self._publisher = publisher
        self._writer = writer
        self._explain = explain
        self._enrich = enrich
        self.store = store or AggregationStore()
        self._enrich_accepts_raw_url = "raw_url" in inspect.signature(enrich).parameters
        self._finalized_ids: set[tuple[str, str]] = set()

    # ------------------------------------------------------------------ dispatch
    def handle(self, topic: str, payload: dict[str, Any]) -> None:
        if topic == TOPIC_SCAN:
            self._on_scan(payload)
        elif topic == TOPIC_SANDBOX:
            self._on_sandbox(payload)
        elif topic == TOPIC_VISION:
            self._on_vision(payload)
        else:  # pragma: no cover - guarded by subscription list
            raise ValueError(f"unexpected topic {topic}")

    # ------------------------------------------------------------------ handlers
    def _on_scan(self, event: dict[str, Any]) -> None:
        key = (event["tenant_id"], event["scan_id"])
        if key in self._finalized_ids:
            log.info("duplicate url.scan.requested scan_id=%s ignored", event["scan_id"])
            return
        ctx = ScanContext(
            tenant_id=event["tenant_id"],
            scan_id=event["scan_id"],
            url_hash=event["url_hash"],
            trace_id=event["trace_id"],
            raw_url=event["raw_url"],
            normalized_host=event["normalized_host"],
            fast_verdict=event["verdict"],
            fast_score=float(event["risk_score"]),
            lexical_features=event["lexical_features"],
        )
        ctx.enrichment = (
            self._enrich(event["normalized_host"], raw_url=event["raw_url"])
            if self._enrich_accepts_raw_url
            else self._enrich(event["normalized_host"])
        )
        ctx.shap_explanation = self._explain(event["lexical_features"])
        self.store.open(ctx)
        out = {
            "schema_version": "1.0.0",
            "event_id": str(uuid.uuid4()),
            "tenant_id": ctx.tenant_id,
            "url_hash": ctx.url_hash,
            "occurred_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "trace_id": ctx.trace_id,
            "scan_id": ctx.scan_id,
            "raw_url": ctx.raw_url,
            "normalized_host": ctx.normalized_host,
            "scan_stage": "ENRICHMENT",
            "enrichment_data": ctx.enrichment,
            "shap_explanation": ctx.shap_explanation,
        }
        validate_event(TOPIC_ENRICHMENT, out)
        self._publisher.publish(TOPIC_ENRICHMENT, out)

    def _on_sandbox(self, event: dict[str, Any]) -> None:
        ctx = self.store.get(event["tenant_id"], event["scan_id"])
        if ctx is None:
            log.warning("sandbox result for unknown scan; ignored")
            return
        ctx.sandbox = {
            "screenshot_s3_key": event["screenshot_s3_key"],
            "dom_s3_key": event["dom_s3_key"],
            "http_status": event["http_status"],
        }
        self._finalize_if_ready(ctx)

    def _on_vision(self, event: dict[str, Any]) -> None:
        ctx = self.store.get(event["tenant_id"], event["scan_id"])
        if ctx is None:
            log.warning("vision result for unknown scan; ignored")
            return
        ctx.vision = {
            "matched_brand": event["matched_brand"],
            "official_domain": event["official_domain"],
            "similarity": event["similarity"],
            "is_official_domain": event["is_official_domain"],
        }
        self._finalize_if_ready(ctx)

    # ------------------------------------------------------------------ finalize
    def _finalize_if_ready(self, ctx: ScanContext) -> None:
        if self.store.is_ready(ctx):
            self._finalize(ctx)

    def _finalize(self, ctx: ScanContext) -> None:
        self.store.close(ctx.tenant_id, ctx.scan_id)
        if len(self._finalized_ids) >= 4096:
            self._finalized_ids.clear()
        self._finalized_ids.add((ctx.tenant_id, ctx.scan_id))
        event = build_final_event(ctx)
        validate_event(TOPIC_FINAL, event)
        if self._writer is not None:
            self._writer.write_final(event)
        self._publisher.publish(TOPIC_FINAL, event)

    def flush_stale(self) -> int:
        """Finalize scans whose sandbox/vision never arrived, using the evidence at hand."""
        stale = self.store.stale()
        for ctx in stale:
            self._finalize(ctx)
        return len(stale)
