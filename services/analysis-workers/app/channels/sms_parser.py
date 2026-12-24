"""SMS / Smishing text analyzer with shortener/lure detection and strict PII redaction."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

_URL_RE = re.compile(r"https?://[^\s<>\"')\]\\]{4,512}", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?:\+?\d[\d\s().-]{7,}\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_OTP_RE = re.compile(r"(?i)\b(?:otp|code|pin)\s*(?:is|:)?\s*\d{4,8}\b")

_SMISHING_LURES = (
    "package held",
    "customs fee",
    "redelivery",
    "account suspended",
    "unusual activity",
    "verify immediately",
    "overdue toll",
    "tax refund",
    "claim your prize",
    "click below",
)
_SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "shorturl.at"})


def redact_sms_pii(message: str) -> str:
    red = _EMAIL_RE.sub("[REDACTED_EMAIL]", message or "")
    red = _OTP_RE.sub("[REDACTED_OTP]", red)
    return _PHONE_RE.sub("[REDACTED_PHONE]", red).strip()[:320]


def analyze_sms_message(
    text: str,
    *,
    url_scorer: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("SMS text is empty")

    low = raw.lower()
    urls = list(dict.fromkeys(u.rstrip(".,;:)") for u in _URL_RE.findall(raw)))[:15]
    lures = [p for p in _SMISHING_LURES if p in low]
    findings: list[dict[str, Any]] = []

    if lures:
        findings.append(
            {
                "signal_id": "smishing_urgency_lure",
                "severity": "medium",
                "confidence": 78,
                "evidence": f"Detected smishing lure phrases: {', '.join(lures[:4])}",
                "source": "sms_parser",
            }
        )

    short_hosts = [
        (urlsplit(u).hostname or "").lower()
        for u in urls
        if (urlsplit(u).hostname or "").lower() in _SHORTENERS
    ]
    if short_hosts and lures:
        findings.append(
            {
                "signal_id": "smishing_obfuscated_shortlink",
                "severity": "high",
                "confidence": 85,
                "evidence": f"Urgency lure paired with URL shortener ({short_hosts[0]})",
                "source": "sms_parser",
            }
        )

    assessments: list[dict[str, Any]] = []
    if url_scorer and urls:
        for u in urls:
            res = url_scorer(u)
            assessments.append({"url": u, **res})
            v = str(res.get("verdict") or "").upper()
            if v in {"PHISHING", "MALICIOUS", "BLOCKED"}:
                findings.append(
                    {
                        "signal_id": "sms_malicious_url",
                        "severity": "critical",
                        "confidence": 94,
                        "evidence": f"SMS contains {v} URL ({urlsplit(u).hostname or 'unknown'})",
                        "source": "url_correlation",
                    }
                )

    weights = {"critical": 50, "high": 30, "medium": 18, "low": 8}
    score = min(100, sum(weights.get(str(f["severity"]), 0) for f in findings))
    verdict = "PHISHING" if score >= 70 else ("SUSPICIOUS" if score >= 35 else "BENIGN")

    return {
        "channel": "sms",
        "message_redacted": redact_sms_pii(raw),
        "verdict": verdict,
        "risk_score": score,
        "findings": findings,
        "extracted_urls": urls,
        "url_assessments": assessments,
    }
