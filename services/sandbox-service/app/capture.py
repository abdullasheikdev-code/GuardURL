"""Isolated page capture (Playwright) for the slow path.

Security model (Part 7 — strict isolation & zero ``--no-sandbox`` in production):
  * Both initial target URLs and every sub-resource / redirect URL pass strict SSRF &
    alternative-IP (int/hex/octal/IPv4-mapped-IPv6/CGNAT) validation + DNS verification.
  * Chromium is NEVER launched with ``--no-sandbox``.
  * Public untrusted URL browsing is disabled by default unless ``SANDBOX_ISOLATION_VERIFIED=true``
    confirming container/gVisor/Firecracker runtime isolation and egress firewalling.
"""

from __future__ import annotations

import ipaddress
import os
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

_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".corp",
    ".home.arpa",
    ".svc",
    ".cluster.local",
)
_BLOCKED_EXACT_HOSTS = frozenset(
    {"localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data"}
)


def _default_resolver(host: str) -> list[str]:
    return sorted({str(i[4][0]) for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def _parse_ip_flexible(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    clean = raw_host.strip().strip("[]").split("%", 1)[0]
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass
    try:
        if clean.lower().startswith("0x") or clean.isdigit():
            val = int(clean, 16 if clean.lower().startswith("0x") else 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
    except ValueError:
        pass
    parts = clean.split(".")
    # Reject and decode compact POSIX IPv4 forms such as 127.1 (2-part), 10.1.2 (3-part), or 4-part octal/hex
    if 2 <= len(parts) <= 4 and all(p for p in parts):
        nums: list[int] = []
        for p in parts:
            try:
                base = 16 if p.lower().startswith("0x") else (8 if len(p) > 1 and p.startswith("0") else 10)
                num = int(p, base)
            except ValueError:
                nums = []
                break
            if num < 0:
                nums = []
                break
            nums.append(num)
        if len(nums) == len(parts):
            try:
                if len(nums) == 4 and all(n <= 255 for n in nums):
                    return ipaddress.IPv4Address(bytes(nums))
                if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
                    return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
                if len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            except ValueError:
                pass
    return None


def _is_public(address: str) -> bool:
    ip = _parse_ip_flexible(address)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48"):
            # Unwrap NAT64 RFC 6052/8215 last 32 bits as embedded IPv4
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def request_allowed(url: str, resolver: Resolver = _default_resolver) -> bool:
    """True only for http(s) URLs whose host resolves exclusively to public addresses."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return False
    host = parts.hostname.rstrip(".").lower()
    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        return False

    literal_ip = _parse_ip_flexible(host)
    if literal_ip is not None:
        addresses = [str(literal_ip)]
    else:
        try:
            addresses = resolver(host)
        except OSError:
            return False
    return bool(addresses) and all(_is_public(a) for a in addresses)


def is_sandbox_browsing_enabled() -> bool:
    """Public untrusted browsing requires explicit isolated runtime confirmation."""
    return os.environ.get("SANDBOX_ISOLATION_VERIFIED", "").strip().lower() == "true"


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


def capture_with_telemetry(
    url: str,
    *,
    passive_html_bytes: int | None = None,
) -> tuple[bytes | None, bytes | None, int | None, dict[str, Any] | None]:
    """Run an isolated Playwright capture with full network/DOM/download telemetry."""
    if not is_sandbox_browsing_enabled():
        return None, None, None, None
    if not request_allowed(url):
        return None, None, None, None

    from playwright.sync_api import sync_playwright  # lazy import

    from .telemetry import build_telemetry_report

    with sync_playwright() as pw:
        # Chromium OS sandbox MUST remain enabled; only disable /dev/shm pressure safely.
        browser = pw.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        try:
            context = browser.new_context(
                viewport=VIEWPORT,
                accept_downloads=False,
                java_script_enabled=True,
                service_workers="block",
                permissions=[],
            )
            blocked_ssrf: list[str] = []
            network_reqs: list[dict[str, str]] = []
            blocked_downloads: list[str] = []
            redirect_chain: list[str] = []

            def guard(route: Any) -> None:
                req_url = str(route.request.url)
                if request_allowed(req_url):
                    if len(network_reqs) < 200:
                        network_reqs.append(
                            {
                                "url": req_url[:512],
                                "resource_type": str(getattr(route.request, "resource_type", "other")),
                                "method": str(getattr(route.request, "method", "GET")),
                            }
                        )
                    route.continue_()
                else:
                    blocked_ssrf.append(req_url[:512])
                    route.abort("blockedbyclient")

            context.route("**/*", guard)
            page = context.new_page()

            def _on_download(download: Any) -> None:
                blocked_downloads.append(str(getattr(download, "url", ""))[:512])
                try:
                    download.cancel()
                except Exception:  # noqa: BLE001
                    pass

            page.on("download", _on_download)
            page.on(
                "framenavigated",
                lambda frame: redirect_chain.append(str(frame.url)[:512])
                if frame == page.main_frame and len(redirect_chain) < 30
                else None,
            )

            status: int | None = None
            try:
                response = page.goto(url, timeout=NAV_TIMEOUT_MS, wait_until="load")
                final_url = response.url if response else page.url
                if not request_allowed(final_url):
                    blocked_ssrf.append(final_url[:512])
                    return None, None, None, None
                status = response.status if response else None
                png = page.screenshot(type="png", full_page=False)
                html_text = page.content()
                dom = html_text.encode("utf-8")[:MAX_DOM_BYTES]
                telemetry = build_telemetry_report(
                    initial_url=url,
                    final_url=final_url,
                    http_status=status,
                    rendered_html=html_text,
                    redirect_chain=redirect_chain,
                    network_requests=network_reqs,
                    blocked_ssrf_requests=blocked_ssrf,
                    blocked_downloads=blocked_downloads,
                    passive_html_bytes=passive_html_bytes,
                )
                return png, dom, status, telemetry.to_dict()
            except Exception:  # noqa: BLE001 - browser failure degrades safely without crash
                return None, None, status, None
        finally:
            browser.close()


def capture(url: str) -> tuple[bytes | None, bytes | None, int | None]:
    """Run an isolated capture only when SSRF-clean AND runtime isolation is verified.

    Never passes ``--no-sandbox`` to Chromium. Disabled by default until deployed in an
    isolated sandbox runtime (gVisor/Firecracker + egress policy) with SANDBOX_ISOLATION_VERIFIED=true.
    """
    png, dom, status, _ = capture_with_telemetry(url)
    return png, dom, status
