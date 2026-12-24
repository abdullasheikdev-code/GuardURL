"""Playwright behavioral telemetry container for isolated sandbox captures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .behavior_rules import evaluate_behavioral_findings, inspect_rendered_dom, registered_domain


@dataclass(slots=True)
class SandboxTelemetry:
    initial_url: str
    final_url: str
    http_status: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    network_requests: list[dict[str, str]] = field(default_factory=list)
    third_party_request_hosts: list[str] = field(default_factory=list)
    blocked_ssrf_requests: list[str] = field(default_factory=list)
    blocked_downloads: list[str] = field(default_factory=list)
    dom_summary: dict[str, Any] = field(default_factory=dict)
    behavioral_assessment: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_telemetry_report(
    *,
    initial_url: str,
    final_url: str,
    http_status: int | None,
    rendered_html: str,
    redirect_chain: list[str] | None = None,
    network_requests: list[dict[str, str]] | None = None,
    blocked_ssrf_requests: list[str] | None = None,
    blocked_downloads: list[str] | None = None,
    passive_html_bytes: int | None = None,
) -> SandboxTelemetry:
    """Assemble and score a deterministic SandboxTelemetry snapshot from captured events."""
    reqs = list(network_requests or [])[:200]
    base_reg = registered_domain(final_url or initial_url)
    third_party_hosts = sorted(
        {
            registered_domain(r.get("url", ""))
            for r in reqs
            if r.get("url") and registered_domain(r["url"]) and registered_domain(r["url"]) != base_reg
        }
    )
    dom_summary = inspect_rendered_dom(final_url or initial_url, rendered_html)
    assessment = evaluate_behavioral_findings(
        page_url=final_url or initial_url,
        dom_summary=dom_summary,
        blocked_ssrf_requests=blocked_ssrf_requests,
        blocked_downloads=blocked_downloads,
        redirect_chain=redirect_chain,
        passive_html_bytes=passive_html_bytes,
        rendered_html_bytes=len(rendered_html.encode("utf-8", errors="ignore")),
    )
    return SandboxTelemetry(
        initial_url=initial_url,
        final_url=final_url or initial_url,
        http_status=http_status,
        redirect_chain=list(redirect_chain or [])[:30],
        network_requests=reqs,
        third_party_request_hosts=third_party_hosts[:50],
        blocked_ssrf_requests=list(blocked_ssrf_requests or [])[:30],
        blocked_downloads=list(blocked_downloads or [])[:30],
        dom_summary=dom_summary,
        behavioral_assessment=assessment,
    )
