"""url.enrichment.completed -> capture -> MinIO -> url.sandbox.completed."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from .capture import build_sandbox_event, object_keys


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, content_type: str) -> None: ...


Capture = Callable[[str], tuple[bytes | None, bytes | None, int | None]]


def handle_enrichment_completed(
    event: dict[str, Any],
    *,
    capture: Capture,
    store: ObjectStore,
    publish: Callable[[str, dict[str, Any]], None],
) -> dict[str, Any]:
    """Always emits a sandbox event so the aggregator never waits on an unreachable site."""
    dns_status = (event.get("enrichment_data", {}).get("dns", {}) or {}).get("status")
    png = dom = None
    status: int | None = None
    if dns_status == "ok":  # never launch a browser for hosts that failed or were blocked upstream
        png, dom, status = capture(event["raw_url"])
    keys = object_keys(event["tenant_id"], event["url_hash"], event["scan_id"])
    screenshot_key = dom_key = None
    if png:
        store.put(keys.screenshot, png, "image/png")
        screenshot_key = keys.screenshot
    if dom:
        store.put(keys.dom, dom, "text/html")
        dom_key = keys.dom
    out = build_sandbox_event(
        scan=event, screenshot_key=screenshot_key, dom_key=dom_key, http_status=status
    )
    publish("url.sandbox.completed", out)
    return out
