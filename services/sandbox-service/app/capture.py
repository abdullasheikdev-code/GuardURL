"""Isolated page capture (Playwright) for the slow path.

Security model (defence in depth; production adds gVisor/Firecracker + egress firewall):
  * The target host is validated with the SSRF guard before the browser starts.
  * EVERY browser request (redirects, sub-resources) is re-validated through a route handler, so
    a public page cannot make the browser reach loopback, private ranges or metadata endpoints.
  * Only http/https; downloads, permissions and service workers are disabled; hard time limits.
  * The service has no ML dependencies and never executes captured content outside the browser.
"""

from __future__ import annotations

import socket
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

NAV_TIMEOUT_MS = 15_000
MAX_DOM_BYTES = 2_000_000
VIEWPORT = {"width": 1280, "height": 800}
Resolver = Callable[[str], list[str]]


def _default_resolver(host: str) -> list[str]:
    return sorted({str(i[4][0]) for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def _is_public(address: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def request_allowed(url: str, resolver: Resolver = _default_resolver) -> bool:
    """True only for http(s) URLs whose host resolves exclusively to public addresses."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return False
    host = parts.hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        import ipaddress

        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        try:
            addresses = resolver(host)
        except OSError:
            return False
    return bool(addresses) and all(_is_public(a) for a in addresses)


@dataclass(frozen=True, slots=True)
class ObjectKeys:
    screenshot: str
    dom: str


def object_keys(tenant_id: str, url_hash: str, scan_id: str) -> ObjectKeys:
    """Tenant-prefixed MinIO keys; inputs are validated upstream as UUID / sha256 hex."""
    prefix = f"{tenant_id}/{url_hash}/{scan_id}"
    return ObjectKeys(screenshot=f"screenshots/{prefix}.png", dom=f"dom/{prefix}.html")


def build_sandbox_event(
    *,
    scan: dict[str, Any],
    screenshot_key: str | None,
    dom_key: str | None,
    http_status: int | None,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": scan["tenant_id"],
        "url_hash": scan["url_hash"],
        "occurred_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "trace_id": scan["trace_id"],
        "scan_id": scan["scan_id"],
        "raw_url": scan["raw_url"],
        "normalized_host": scan["normalized_host"],
        "scan_stage": "SANDBOX",
        "screenshot_s3_key": screenshot_key,
        "dom_s3_key": dom_key,
        "http_status": http_status,
    }


def capture(url: str) -> tuple[bytes | None, bytes | None, int | None]:
    """Run an isolated capture. Returns (png, dom_html, http_status); None on failure.

    Requires ``playwright`` + installed Chromium (not part of the Phase 5 verification env).
    """
    if not request_allowed(url):
        return None, None, None
    from playwright.sync_api import sync_playwright  # lazy import

    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        try:
            context = browser.new_context(
                viewport=VIEWPORT,
                accept_downloads=False,
                java_script_enabled=True,
                service_workers="block",
                permissions=[],
            )

            def guard(route: Any) -> None:
                if request_allowed(route.request.url):
                    route.continue_()
                else:
                    route.abort("blockedbyclient")

            context.route("**/*", guard)
            page = context.new_page()
            status: int | None = None
            try:
                response = page.goto(url, timeout=NAV_TIMEOUT_MS, wait_until="load")
                status = response.status if response else None
                png = page.screenshot(type="png", full_page=False)
                dom = page.content().encode("utf-8")[:MAX_DOM_BYTES]
                return png, dom, status
            except Exception:  # noqa: BLE001 - any browser failure must degrade to "no capture"
                return None, None, status
        finally:
            browser.close()
