"""RFC-5322 / MIME email phishing analyzer with SPF/DKIM/DMARC, anchor spoofing, and PII redaction."""

from __future__ import annotations

import email
import re
from collections.abc import Callable
from email import policy
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlsplit

MAX_EMAIL_BYTES = 10 * 1024 * 1024
_EMAIL_PII_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ANCHOR_RE = re.compile(
    r"""(?is)<a\b[^>]*\bhref\s*=\s*(?:["']([^"']+)["']|([^\s>]+))[^>]*>(.*?)</a>"""
)
_URL_RE = re.compile(r"https?://[^\s<>\"')\]\\]{4,512}", re.IGNORECASE)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")


def redact_email_pii(text: str, *, max_len: int = 500) -> str:
    return _EMAIL_PII_RE.sub("[REDACTED_EMAIL]", (text or "").strip())[:max_len]


def _addr_domain(header_val: str) -> str:
    _, addr = parseaddr(header_val or "")
    if "@" not in addr:
        return ""
    return addr.split("@", 1)[1].strip().lower()


def analyze_email_message(
    raw_eml: bytes | str,
    *,
    url_scorer: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Inspect .eml bytes or text without executing attachments or logging raw PII."""
    raw_bytes = raw_eml.encode("utf-8", errors="ignore") if isinstance(raw_eml, str) else raw_eml
    if not raw_bytes or len(raw_bytes) > MAX_EMAIL_BYTES:
        raise ValueError("Email payload empty or exceeds 10MB limit")

    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    from_dom = _addr_domain(str(msg.get("From") or ""))
    reply_to_dom = _addr_domain(str(msg.get("Reply-To") or ""))
    return_path_dom = _addr_domain(str(msg.get("Return-Path") or ""))
    auth_results = str(msg.get("Authentication-Results") or "").lower()
    subject_redacted = redact_email_pii(str(msg.get("Subject") or ""), max_len=160)

    findings: list[dict[str, Any]] = []
    if "spf=fail" in auth_results or "dmarc=fail" in auth_results or "dkim=fail" in auth_results:
        failed_mechs = [m.upper() for m in ("spf", "dkim", "dmarc") if f"{m}=fail" in auth_results]
        findings.append(
            {
                "signal_id": "email_auth_failure",
                "severity": "high",
                "confidence": 92,
                "evidence": f"Email authentication failed: {', '.join(failed_mechs)}",
                "source": "email_parser",
            }
        )

    if from_dom and reply_to_dom and from_dom != reply_to_dom:
        findings.append(
            {
                "signal_id": "email_reply_to_mismatch",
                "severity": "medium",
                "confidence": 80,
                "evidence": f"From domain '{from_dom}' differs from Reply-To domain '{reply_to_dom}'",
                "source": "email_parser",
            }
        )
    if from_dom and return_path_dom and from_dom != return_path_dom:
        findings.append(
            {
                "signal_id": "email_return_path_mismatch",
                "severity": "medium",
                "confidence": 75,
                "evidence": f"From domain '{from_dom}' differs from Return-Path '{return_path_dom}'",
                "source": "email_parser",
            }
        )

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachment_names: list[str] = []
    for part in msg.walk():
        disp = str(part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        if fname or disp == "attachment":
            attachment_names.append(str(fname or "unnamed.bin")[:120])
            continue
        ctype = (part.get_content_type() or "").lower()
        try:
            content = part.get_content()
        except Exception:  # noqa: BLE001
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="ignore")
        if ctype == "text/html":
            html_parts.append(str(content))
        elif ctype.startswith("text/"):
            plain_parts.append(str(content))

    extracted_urls: list[str] = []
    spoofed_anchors: list[dict[str, str]] = []
    for html in html_parts:
        for href_q, href_u, inner in _ANCHOR_RE.findall(html):
            href = (href_q or href_u or "").strip()
            if href.startswith(("http://", "https://")):
                extracted_urls.append(href[:512])
            visible = _TAG_STRIP_RE.sub("", inner).strip()
            if "http" in visible.lower() or re.search(r"\b[a-z0-9-]+\.[a-z]{2,10}\b", visible.lower()):
                vis_match = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,10})", visible.lower())
                href_host = (urlsplit(href).hostname or "").lower()
                if vis_match and href_host and not href_host.endswith(vis_match.group(1)):
                    spoofed_anchors.append({"displayed": vis_match.group(1), "href_host": href_host})
        extracted_urls.extend(_URL_RE.findall(html))

    for txt in plain_parts:
        extracted_urls.extend(_URL_RE.findall(txt))

    if spoofed_anchors:
        first = spoofed_anchors[0]
        findings.append(
            {
                "signal_id": "email_deceptive_href_anchor",
                "severity": "critical",
                "confidence": 94,
                "evidence": f"Link text displays '{first['displayed']}' while href points to '{first['href_host']}'",
                "source": "email_parser",
            }
        )

    dedup_urls = list(dict.fromkeys(u.rstrip(".,;:)") for u in extracted_urls))[:30]
    url_assessments: list[dict[str, Any]] = []
    if url_scorer and dedup_urls:
        for u in dedup_urls[:15]:
            res = url_scorer(u)
            url_assessments.append({"url": redact_email_pii(u, max_len=240), **res})
            v = str(res.get("verdict") or "").upper()
            if v in {"PHISHING", "MALICIOUS", "BLOCKED"}:
                findings.append(
                    {
                        "signal_id": "email_malicious_link",
                        "severity": "critical",
                        "confidence": 93,
                        "evidence": f"Email body links to {v} URL ({urlsplit(u).hostname or 'unknown'})",
                        "source": "url_correlation",
                    }
                )

    weights = {"critical": 50, "high": 30, "medium": 16, "low": 8}
    score = min(100, sum(weights.get(str(f["severity"]), 0) for f in findings))
    verdict = "PHISHING" if score >= 70 else ("SUSPICIOUS" if score >= 35 else "BENIGN")

    return {
        "channel": "email",
        "from_domain": from_dom,
        "reply_to_domain": reply_to_dom,
        "subject_redacted": subject_redacted,
        "verdict": verdict,
        "risk_score": score,
        "findings": findings,
        "extracted_urls": dedup_urls,
        "url_assessments": url_assessments,
        "attachment_names": attachment_names,
    }
