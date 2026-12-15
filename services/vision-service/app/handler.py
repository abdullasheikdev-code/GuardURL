"""url.sandbox.completed -> CLIP embedding -> brand match -> url.vision.completed."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Protocol

import numpy as np

from .matcher import BrandIndex


class Embedder(Protocol):
    def embed_png(self, png_bytes: bytes) -> np.ndarray: ...


def handle_sandbox_completed(
    event: dict[str, Any],
    *,
    fetch: Callable[[str], bytes],
    embedder: Embedder,
    index: BrandIndex,
    publish: Callable[[str, dict[str, Any]], None],
) -> dict[str, Any] | None:
    """Emit a vision result for every capture. Events without a screenshot are skipped; the
    aggregator treats a missing screenshot as 'no vision evidence', never as 'safe'."""
    key = event.get("screenshot_s3_key")
    if not key:
        return None
    match = index.match(embedder.embed_png(fetch(key)), event["normalized_host"])
    out = {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": event["tenant_id"],
        "url_hash": event["url_hash"],
        "occurred_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "trace_id": event["trace_id"],
        "scan_id": event["scan_id"],
        "raw_url": event["raw_url"],
        "normalized_host": event["normalized_host"],
        "matched_brand": match.matched_brand,
        "official_domain": match.official_domain,
        "similarity": match.similarity,
        "is_official_domain": match.is_official_domain,
    }
    publish("url.vision.completed", out)
    return out
