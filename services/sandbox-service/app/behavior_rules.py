"""Deterministic behavioral phishing & malware rules for the isolated Playwright sandbox."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import tldextract

_OFFLINE_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)

_FORM_RE = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
_ACTION_RE = re.compile(r"""(?is)\baction\s*=\s*(?:["']([^"']*)["']|([^\s>]+))""")
_PASSWORD_INPUT_RE = re.compile(r"""(?is)<input\b[^>]*type\s*=\s*["']?password["']?""")
_META_REFRESH_RE = re.compile(r"""(?is)<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)""")
_HIDDEN_IFRAME_RE = re.compile(r"""(?is)<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0)[^>]*>""")
_SCRIPT_SRC_RE = re.compile(r"""(?is)<script\b[^>]*\bsrc\s*=\s*(?:["']([^"']+)["']|([^\s>]+))""")
_EVAL_ATOB_RE = re.compile(r"(?is)(?:\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)|\bnew\s+Function\s*\()")
_EVASION_TRAP_RE = re.compile(r"(?is)(?:oncontextmenu\s*=\s*[\"']return\s+false|event\.keyCode\s*===?\s*123|disable-devtool)")

RISKY_DOWNLOAD_EXTENSIONS = (".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".lnk", ".iso", ".img", ".dll", ".apk")


def registered_domain(url_or_host: str) -> str:
    host = (urlsplit(url_or_host).hostname or url_or_host or "").strip().lower()
    if not host:
        return ""
    ext = _OFFLINE_EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host


def inspect_rendered_dom(page_url: str, html: str) -> dict[str, Any]:
    """Extract deterministic security facts from rendered HTML without running arbitrary JS."""
    page_reg = registered_domain(page_url)
    password_fields = len(_PASSWORD_INPUT_RE.findall(html))
    form_targets: list[dict[str, Any]] = []
    external_credential_post = False
    insecure_credential_post = False

    for attrs, body in _FORM_RE.findall(html):
        has_pw = bool(_PASSWORD_INPUT_RE.search(body))
        action_match = _ACTION_RE.search(attrs)
        raw_action = (action_match.group(1) or action_match.group(2) or "").strip() if action_match else ""
        resolved_action = urljoin(page_url, raw_action) if raw_action else page_url
        action_reg = registered_domain(resolved_action)
        action_scheme = urlsplit(resolved_action).scheme.lower()
        is_cross_domain = bool(action_reg and page_reg and action_reg != page_reg)
        if has_pw and is_cross_domain:
            external_credential_post = True
        if has_pw and page_url.lower().startswith("https://") and action_scheme == "http":
            insecure_credential_post = True
        form_targets.append(
            {
                "action": resolved_action[:512],
                "action_domain": action_reg,
                "has_password_input": has_pw,
                "cross_domain": is_cross_domain,
            }
        )

    meta_redirects = [urljoin(page_url, m.strip()) for m in _META_REFRESH_RE.findall(html)]
    hidden_iframes = len(_HIDDEN_IFRAME_RE.findall(html))
    script_hosts = sorted(
        {
            registered_domain(urljoin(page_url, (a or b).strip()))
            for a, b in _SCRIPT_SRC_RE.findall(html)
            if (a or b).strip()
        }
    )
    third_party_script_hosts = [h for h in script_hosts if h and h != page_reg]
    obfuscated_js = bool(_EVAL_ATOB_RE.search(html))
    anti_analysis_trap = bool(_EVASION_TRAP_RE.search(html))

    return {
        "page_domain": page_reg,
        "password_input_count": password_fields,
        "form_targets": form_targets,
        "external_credential_post": external_credential_post,
        "insecure_credential_post": insecure_credential_post,
        "meta_redirect_targets": meta_redirects[:10],
        "hidden_iframe_count": hidden_iframes,
        "third_party_script_hosts": third_party_script_hosts[:25],
        "obfuscated_js_detected": obfuscated_js,
        "anti_analysis_trap_detected": anti_analysis_trap,
    }


def evaluate_behavioral_findings(
    *,
    page_url: str,
    dom_summary: dict[str, Any],
    blocked_ssrf_requests: list[str] | None = None,
    blocked_downloads: list[str] | None = None,
    redirect_chain: list[str] | None = None,
    passive_html_bytes: int | None = None,
    rendered_html_bytes: int | None = None,
) -> dict[str, Any]:
    """Score isolated browser behavioral telemetry deterministically."""
    findings: list[dict[str, Any]] = []
    ssrf_blocks = list(blocked_ssrf_requests or [])
    downloads = list(blocked_downloads or [])
    redirects = list(redirect_chain or [])

    if ssrf_blocks:
        findings.append(
            {
                "signal_id": "sandbox_ssrf_attempt",
                "severity": "critical",
                "confidence": 98,
                "evidence": f"Page attempted {len(ssrf_blocks)} blocked request(s) to prohibited/internal destinations",
                "source": "playwright_sandbox",
            }
        )

    if dom_summary.get("external_credential_post"):
        findings.append(
            {
                "signal_id": "external_credential_form_exfil",
                "severity": "critical",
                "confidence": 92,
                "evidence": "Password login form submits credentials to a different registered domain",
                "source": "playwright_sandbox",
            }
        )
    elif dom_summary.get("insecure_credential_post"):
        findings.append(
            {
                "signal_id": "insecure_credential_form_post",
                "severity": "high",
                "confidence": 88,
                "evidence": "HTTPS page submits password form over unencrypted HTTP",
                "source": "playwright_sandbox",
            }
        )

    risky_downloads = [
        d for d in downloads if urlsplit(d).path.lower().endswith(RISKY_DOWNLOAD_EXTENSIONS)
    ]
    if risky_downloads:
        findings.append(
            {
                "signal_id": "unsolicited_executable_download",
                "severity": "high",
                "confidence": 90,
                "evidence": f"Triggered blocked executable/archive download: {risky_downloads[0][:180]}",
                "source": "playwright_sandbox",
            }
        )
    elif downloads:
        findings.append(
            {
                "signal_id": "unsolicited_download_blocked",
                "severity": "medium",
                "confidence": 75,
                "evidence": f"Blocked {len(downloads)} automatic browser download attempt(s)",
                "source": "playwright_sandbox",
            }
        )

    if dom_summary.get("obfuscated_js_detected") and (
        dom_summary.get("password_input_count", 0) > 0 or dom_summary.get("anti_analysis_trap_detected")
    ):
        findings.append(
            {
                "signal_id": "obfuscated_js_credential_evasion",
                "severity": "high",
                "confidence": 84,
                "evidence": "Obfuscated eval/atob/Function execution alongside password fields or devtools traps",
                "source": "playwright_sandbox",
            }
        )
    elif dom_summary.get("anti_analysis_trap_detected"):
        findings.append(
            {
                "signal_id": "anti_inspection_script",
                "severity": "medium",
                "confidence": 70,
                "evidence": "Detected context-menu or developer-tools inspection blocking script",
                "source": "playwright_sandbox",
            }
        )

    if int(dom_summary.get("hidden_iframe_count") or 0) > 0:
        findings.append(
            {
                "signal_id": "hidden_iframe_injection",
                "severity": "medium",
                "confidence": 74,
                "evidence": f"Found {dom_summary['hidden_iframe_count']} hidden/zero-size iframe(s)",
                "source": "playwright_sandbox",
            }
        )

    if dom_summary.get("meta_redirect_targets"):
        findings.append(
            {
                "signal_id": "client_meta_refresh_redirect",
                "severity": "medium",
                "confidence": 72,
                "evidence": f"Client-side meta-refresh redirects to {dom_summary['meta_redirect_targets'][0][:180]}",
                "source": "playwright_sandbox",
            }
        )

    delta_cloaking = False
    if passive_html_bytes is not None and rendered_html_bytes is not None:
        if passive_html_bytes < 512 and rendered_html_bytes > 4096 and dom_summary.get("password_input_count", 0) > 0:
            delta_cloaking = True
            findings.append(
                {
                    "signal_id": "js_rendered_cloaking_delta",
                    "severity": "high",
                    "confidence": 86,
                    "evidence": f"Passive HTML minimal ({passive_html_bytes}B) vs JS-rendered credential page ({rendered_html_bytes}B)",
                    "source": "playwright_sandbox",
                }
            )

    weights = {"critical": 45, "high": 28, "medium": 16, "low": 6, "info": 0}
    raw_score = sum(weights.get(str(f["severity"]), 0) for f in findings)
    return {
        "page_url": page_url,
        "behavior_risk_score": min(100, raw_score),
        "redirect_count": len(redirects),
        "passive_vs_rendered_cloaking": delta_cloaking,
        "findings": findings,
    }
