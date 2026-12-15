"""Prometheus metrics and redacted in-memory ring telemetry for GuardURL inference-service."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest


@dataclass(frozen=True, slots=True)
class TelemetryEventRecord:
    """Sanitized fast-path telemetry record (never contains raw secrets or credentials)."""

    scan_id: str
    trace_id: str
    timestamp_epoch: float
    tenant_id: str
    tenant_slug: str
    normalized_host: str
    url_hash: str
    cache_tier: str
    verdict: str
    policy_override: str | None
    calibrated_prob: float
    latency_ms: float
    kafka_dispatched: bool
    rate_limit_remaining: int


class FastPathMetrics:
    """Collects Prometheus counters/histograms and sanitized rolling SLA telemetry."""

    def __init__(self, max_events: int = 200) -> None:
        self.registry = CollectorRegistry()
        self.requests_total = Counter(
            "guardurl_inference_requests_total",
            "Total fast-path URL scan requests processed",
            ["verdict", "cache_tier"],
            registry=self.registry,
        )
        self.cache_hits_total = Counter(
            "guardurl_inference_cache_tier_total",
            "Cache tier outcomes across Bloom, Redis verdict cache, and ONNX",
            ["tier"],
            registry=self.registry,
        )
        self.latency_ms_hist = Histogram(
            "guardurl_inference_latency_ms",
            "End-to-end fast-path service request duration in milliseconds",
            buckets=(0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 25.0, 40.0, 100.0),
            registry=self.registry,
        )
        self.kafka_dispatched_total = Counter(
            "guardurl_inference_kafka_dispatched_total",
            "Count of uncertain/cache-miss URLs queued to url.scan.requested",
            registry=self.registry,
        )
        self.rate_limit_rejected_total = Counter(
            "guardurl_inference_rate_limit_rejected_total",
            "Requests rejected with HTTP 429 by tenant sliding-window rate limiter",
            ["tenant_id"],
            registry=self.registry,
        )
        self._recent_events: deque[TelemetryEventRecord] = deque(maxlen=max_events)
        self._recent_latencies: deque[float] = deque(maxlen=1000)
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def record_scan(self, rec: TelemetryEventRecord) -> None:
        self.requests_total.labels(verdict=rec.verdict, cache_tier=rec.cache_tier).inc()
        self.cache_hits_total.labels(tier=rec.cache_tier).inc()
        self.latency_ms_hist.observe(rec.latency_ms)
        if rec.kafka_dispatched:
            self.kafka_dispatched_total.inc()

        self._recent_events.appendleft(rec)
        self._recent_latencies.append(rec.latency_ms)

        event_dict = asdict(rec)
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(event_dict)
            except asyncio.QueueFull:
                pass

    def record_rate_limit_reject(self, tenant_id: str) -> None:
        self.rate_limit_rejected_total.labels(tenant_id=tenant_id).inc()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)

    def snapshot_for_tenant(self, tenant_id: str, limit: int = 30) -> dict[str, Any]:
        """Return rolling SLA latency stats and recent events filtered strictly by tenant_id."""
        lats = np.asarray(list(self._recent_latencies), dtype=np.float64)
        if len(lats) > 0:
            p50 = round(float(np.percentile(lats, 50)), 4)
            p95 = round(float(np.percentile(lats, 95)), 4)
            p99 = round(float(np.percentile(lats, 99)), 4)
            max_lat = round(float(np.max(lats)), 4)
        else:
            p50 = p95 = p99 = max_lat = 0.0

        tenant_events = [
            asdict(e) for e in self._recent_events if e.tenant_id == tenant_id
        ][:limit]
        tier_counts = {"BLOOM_HIT": 0, "REDIS_HIT": 0, "ONNX_COMPUTE": 0}
        verdict_counts = {"ALLOW": 0, "UNCERTAIN_SLOW_PATH": 0, "BLOCK": 0}
        for e in self._recent_events:
            if e.tenant_id == tenant_id:
                tier_counts[e.cache_tier] = tier_counts.get(e.cache_tier, 0) + 1
                verdict_counts[e.verdict] = verdict_counts.get(e.verdict, 0) + 1

        return {
            "service": "inference-service",
            "sla_target_ms": 25.0,
            "total_scored_window": len(lats),
            "latency_ms": {"p50": p50, "p95": p95, "p99": p99, "max": max_lat},
            "within_sla_target": p99 < 25.0,
            "tenant_tier_breakdown": tier_counts,
            "tenant_verdict_breakdown": verdict_counts,
            "recent_events": tenant_events,
            "snapshot_epoch": round(time.time(), 3),
        }
