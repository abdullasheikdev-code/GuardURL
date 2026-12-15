"""Final-verdict aggregation for the slow path.

The aggregator is deliberately a small, deterministic, *rule-based* combiner on top of the
calibrated fast-path probability. The adjustment weights below are explicit engineering
heuristics (``RULE_VERSION``), NOT trained or validated coefficients. They are written to the
event under ``enrichment_data.decision`` so every verdict is auditable.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

RULE_VERSION = "aggregator-rules-1"
SCHEMA_VERSION = "1.0.0"

SIGNAL_WEIGHTS = {"high": 0.20, "medium": 0.08, "positive": -0.05, "info": 0.0}
BRAND_IMPERSONATION_WEIGHT = 0.35
MALICIOUS_THRESHOLD = 0.90
PHISHING_THRESHOLD = 0.80
SUSPICIOUS_THRESHOLD = 0.50
MAX_WAIT_SECONDS = 120.0


@dataclass(slots=True)
class ScanContext:
    """Everything known about one scan while the slow path is in flight."""

    tenant_id: str
    scan_id: str
    url_hash: str
    trace_id: str
    raw_url: str
    normalized_host: str
    fast_verdict: str
    fast_score: float
    lexical_features: dict[str, Any]
    created_monotonic: float = field(default_factory=time.monotonic)
    enrichment: dict[str, Any] | None = None
    shap_explanation: dict[str, Any] | None = None
    sandbox: dict[str, Any] | None = None
    vision: dict[str, Any] | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.scan_id)


def decide(ctx: ScanContext) -> dict[str, Any]:
    """Return verdict, risk_score and the audit trail for a scan context."""
    score = ctx.fast_score
    adjustments: list[dict[str, Any]] = []

    for signal in (ctx.enrichment or {}).get("signals", []):
        weight = SIGNAL_WEIGHTS.get(signal.get("severity", "info"), 0.0)
        if weight:
            adjustments.append({"source": "enrichment", "id": signal["id"], "delta": weight})

    brand = None
    if ctx.vision and ctx.vision.get("matched_brand") and not ctx.vision.get("is_official_domain"):
        brand = ctx.vision["matched_brand"]
        adjustments.append(
            {"source": "vision", "id": "brand_impersonation", "delta": BRAND_IMPERSONATION_WEIGHT}
        )

    # Positive signals must not rescue a page that imitates a known brand.
    if brand:
        adjustments = [a for a in adjustments if a["delta"] > 0]
    score = min(1.0, max(0.0, score + sum(a["delta"] for a in adjustments)))

    evidence_seen = bool(ctx.enrichment) or bool(ctx.sandbox) or bool(ctx.vision)
    probes = [
        (ctx.enrichment or {}).get(name, {}).get("status") for name in ("dns", "tls", "whois")
    ]
    all_probes_failed = bool(ctx.enrichment) and not any(p == "ok" for p in probes)

    if not evidence_seen or (all_probes_failed and 0.30 <= ctx.fast_score <= 0.70 and not brand):
        verdict = "UNKNOWN"
    elif brand and score >= PHISHING_THRESHOLD:
        verdict = "PHISHING"
    elif score >= MALICIOUS_THRESHOLD:
        verdict = "MALICIOUS"
    elif score >= PHISHING_THRESHOLD:
        verdict = "PHISHING"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"

    return {
        "verdict": verdict,
        "risk_score": round(score, 6),
        "matched_brand": brand,
        "decision": {
            "rule_version": RULE_VERSION,
            "fast_path_verdict": ctx.fast_verdict,
            "fast_path_score": round(ctx.fast_score, 6),
            "adjustments": adjustments,
            "sandbox_http_status": (ctx.sandbox or {}).get("http_status"),
            "complete": ctx.enrichment is not None and ctx.sandbox is not None,
        },
    }


def build_final_event(ctx: ScanContext, now: datetime | None = None) -> dict[str, Any]:
    """Build a ``url.verdict.final`` payload (caller validates with ``validate_event``)."""
    outcome = decide(ctx)
    stamp = (now or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z")
    enrichment_data = dict(ctx.enrichment or {})
    enrichment_data["decision"] = outcome["decision"]
    if ctx.vision:
        enrichment_data["vision"] = ctx.vision
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "tenant_id": ctx.tenant_id,
        "url_hash": ctx.url_hash,
        "occurred_at": stamp,
        "trace_id": ctx.trace_id,
        "scan_id": ctx.scan_id,
        "raw_url": ctx.raw_url,
        "normalized_host": ctx.normalized_host,
        "verdict": outcome["verdict"],
        "risk_score": outcome["risk_score"],
        "scan_stage": "FINAL",
        "lexical_features": ctx.lexical_features,
        "enrichment_data": enrichment_data,
        "shap_explanation": ctx.shap_explanation or {},
        "screenshot_s3_key": (ctx.sandbox or {}).get("screenshot_s3_key"),
        "matched_brand": outcome["matched_brand"],
    }


class AggregationStore:
    """In-memory join of slow-path events. Kafka keying keeps one scan on one partition."""

    def __init__(self, max_wait_seconds: float = MAX_WAIT_SECONDS) -> None:
        self._pending: dict[tuple[str, str], ScanContext] = {}
        self._max_wait = max_wait_seconds

    def __len__(self) -> int:
        return len(self._pending)

    def open(self, ctx: ScanContext) -> None:
        self._pending[ctx.key] = ctx

    def get(self, tenant_id: str, scan_id: str) -> ScanContext | None:
        return self._pending.get((tenant_id, scan_id))

    def close(self, tenant_id: str, scan_id: str) -> ScanContext | None:
        return self._pending.pop((tenant_id, scan_id), None)

    def is_ready(self, ctx: ScanContext) -> bool:
        if ctx.enrichment is None or ctx.sandbox is None:
            return False
        if ctx.sandbox.get("screenshot_s3_key") and ctx.vision is None:
            return False
        return True

    def stale(self, now_monotonic: float | None = None) -> list[ScanContext]:
        current = now_monotonic if now_monotonic is not None else time.monotonic()
        return [c for c in self._pending.values() if current - c.created_monotonic >= self._max_wait]
