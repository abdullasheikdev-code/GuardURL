"""Evidence loader & sanitizer for GuardURL Security Copilot.

Loads verified scan evidence from PostgreSQL (RLS-enforced via ``guardurl_app`` and
``app.tenant_id``) when ``scan_id`` is provided, or normalizes structured ``scan_evidence``
submitted from the dashboard/API while stripping indirect prompt-injection payloads.
"""

from __future__ import annotations

import os
import re
from typing import Any

from .auth import sanitize_url

_INJECTION_PATTERNS = re.compile(
    r"(ignore (all |previous )?instructions|system\s*:|assistant\s*:|you are now|"
    r"reveal (secret|token|jwt|key)|override verdict|mark (this |it )?safe)",
    re.IGNORECASE,
)


def sanitize_untrusted_text(raw: Any, *, max_len: int = 320) -> str:
    """Strip control characters and prompt-injection imperatives from untrusted evidence strings."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    return _INJECTION_PATTERNS.sub("[FILTERED_UNTRUSTED_TEXT]", text)[:max_len]


def fetch_scan_record_rls(*, tenant_id: str, scan_id: str) -> dict[str, Any] | None:
    """Fetch one scan report strictly under tenant RLS; returns None if DB unavailable or absent."""
    pg_password = os.environ.get("POSTGRES_PASSWORD", "").strip()
    pg_db = os.environ.get("POSTGRES_DB", "").strip()
    pg_user = os.environ.get("POSTGRES_USER", "").strip()
    if not (pg_password and pg_db and pg_user and scan_id):
        return None
    try:
        import psycopg2

        conn = psycopg2.connect(
            host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
            port=int(os.environ.get("POSTGRES_PORT", "5433")),
            dbname=pg_db,
            user=pg_user,
            password=pg_password,
            connect_timeout=1,
        )
        try:
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE guardurl_app")
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """
                    SELECT raw_url, normalized_host, verdict, risk_score,
                           enrichment_data, shap_explanation, screenshot_s3_key
                      FROM scan_reports
                     WHERE id = %s
                     LIMIT 1
                    """,
                    (scan_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "scan_id": scan_id,
                    "raw_url": row[0],
                    "normalized_host": row[1],
                    "verdict": row[2],
                    "risk_score": float(row[3]) if row[3] is not None else None,
                    "enrichment_data": row[4] or {},
                    "shap_explanation": row[5] or {},
                    "screenshot_s3_key": row[6],
                }
        finally:
            conn.close()
    except Exception:
        return None


def extract_grounded_facts(
    *,
    target_url: str | None,
    enrichment_data: dict[str, Any] | None = None,
    shap_explanation: dict[str, Any] | None = None,
    vision_result: dict[str, Any] | None = None,
    behavioral_result: dict[str, Any] | None = None,
    graph_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build sanitized, fact-checked evidence claims from actual scan telemetry (no guessing)."""
    enr = enrichment_data or {}
    claims: list[dict[str, str]] = []
    missing_sources: list[str] = []

    # 1. DNS & Network
    dns = enr.get("dns") or {}
    if dns.get("status") == "ok":
        addrs = [sanitize_untrusted_text(a, max_len=64) for a in (dns.get("addresses") or [])[:5]]
        asn = sanitize_untrusted_text(dns.get("asn_org") or dns.get("asn") or "unavailable", max_len=120)
        claims.append(
            {
                "category": "dns_infrastructure",
                "status": "verified",
                "detail": f"Resolved to IP(s) {', '.join(addrs) or 'none listed'} (ASN/Host: {asn}).",
            }
        )
    elif dns.get("status") in {"blocked", "failed"}:
        claims.append(
            {
                "category": "dns_infrastructure",
                "status": str(dns.get("status")),
                "detail": f"DNS probe reported status '{sanitize_untrusted_text(dns.get('status'))}'.",
            }
        )
    else:
        missing_sources.append("dns_infrastructure")

    # 2. TLS Certificate
    tls = enr.get("tls") or {}
    if tls.get("status") == "ok":
        issuer = sanitize_untrusted_text(tls.get("issuer") or "unknown issuer", max_len=120)
        verified = bool(tls.get("verified", True))
        mismatch = bool(tls.get("hostname_mismatch", False))
        expired = bool(tls.get("expired", False))
        flags = [f for cond, f in ((not verified, "untrusted CA"), (mismatch, "hostname mismatch"), (expired, "expired")) if cond]
        suffix = f" [ANOMALIES: {', '.join(flags)}]" if flags else " [valid chain & hostname]"
        claims.append(
            {
                "category": "tls_certificate",
                "status": "anomaly" if flags else "verified",
                "detail": f"TLS issuer={issuer}{suffix}.",
            }
        )
    else:
        missing_sources.append("tls_certificate")

    # 3. Redirect Chain
    redir = enr.get("redirects") or {}
    hops = redir.get("hops") or []
    if hops:
        hop_hosts = [sanitize_url(str(h.get("url") or ""))[:140] for h in hops[:6]]
        claims.append(
            {
                "category": "redirect_chain",
                "status": "cross_domain" if redir.get("cross_domain") else "verified",
                "detail": f"Observed {len(hops)} hop(s): {' -> '.join(hop_hosts)}.",
            }
        )
    elif redir.get("status") in {"PASSED", "ok"}:
        claims.append(
            {
                "category": "redirect_chain",
                "status": "verified",
                "detail": "Zero unexpected cross-domain HTTP redirects observed.",
            }
        )
    else:
        missing_sources.append("redirect_chain")

    # 4. Threat Intelligence Feeds
    ti = enr.get("threat_intel") or {}
    checked = [sanitize_untrusted_text(p, max_len=48) for p in (ti.get("providers_checked") or [])]
    if ti.get("confirmed_malicious"):
        claims.append(
            {
                "category": "threat_intelligence",
                "status": "malicious_hit",
                "detail": f"Confirmed threat-intel feed match across providers: {', '.join(checked) or 'public_feed'}.",
            }
        )
    elif checked:
        claims.append(
            {
                "category": "threat_intelligence",
                "status": "no_match",
                "detail": f"No active feed hits in {', '.join(checked)} (absence of feed hit does not guarantee safety).",
            }
        )
    else:
        missing_sources.append("threat_intelligence")

    # 5. SHAP Feature Drivers
    top_shap = (shap_explanation or {}).get("top_features") or []
    if top_shap:
        drivers = [
            f"{sanitize_untrusted_text(item.get('label') or item.get('feature'), max_len=64)} ({float(item.get('contribution', 0)):+.3f})"
            for item in top_shap[:4]
        ]
        claims.append(
            {
                "category": "ml_shap_attribution",
                "status": "verified",
                "detail": "Top ML drivers: " + ", ".join(drivers) + ".",
            }
        )

    # 6. Computer Vision & OCR
    if vision_result:
        claimed = sanitize_untrusted_text(vision_result.get("claimed_brand") or "", max_len=64)
        ocr_text = sanitize_untrusted_text((vision_result.get("ocr") or {}).get("full_text") or "", max_len=240)
        imp = bool(vision_result.get("visual_impersonation_detected"))
        claims.append(
            {
                "category": "visual_impersonation",
                "status": "detected" if imp else "checked",
                "detail": (
                    f"Visual impersonation detected claiming '{claimed}' on non-official host; sanitized OCR snippet: \"{ocr_text}\"."
                    if imp
                    else f"Visual CV analysis completed (claimed_brand={claimed or 'none'}, impersonation={imp})."
                ),
            }
        )
    else:
        missing_sources.append("visual_impersonation")

    # 7. Isolated Browser Behavioral Telemetry
    if behavioral_result:
        assess = behavioral_result.get("behavioral_assessment") or behavioral_result
        findings = assess.get("findings") or []
        f_ids = [sanitize_untrusted_text(f.get("signal_id"), max_len=64) for f in findings[:5]]
        claims.append(
            {
                "category": "sandbox_behavior",
                "status": "detected" if f_ids else "clean",
                "detail": (
                    f"Dynamic sandbox behavioral signals: {', '.join(f_ids)} (behavior_risk={assess.get('behavior_risk_score', 0)}/100)."
                    if f_ids
                    else "Dynamic sandbox observed zero credential-exfil or download anomalies."
                ),
            }
        )
    else:
        missing_sources.append("sandbox_behavior")

    # 8. Threat Graph Correlation
    if graph_context and graph_context.get("found"):
        rel = [sanitize_untrusted_text(r.get("domain"), max_len=120) for r in (graph_context.get("related_domains") or [])[:5]]
        claims.append(
            {
                "category": "threat_graph",
                "status": "correlated" if rel else "isolated",
                "detail": (
                    f"Infrastructure graph links {len(rel)} related domain(s): {', '.join(rel)}."
                    if rel
                    else "No non-CDN shared campaign infrastructure links found in Threat Graph."
                ),
            }
        )
    else:
        missing_sources.append("threat_graph")

    return {
        "target_url": sanitize_url(target_url) if target_url else None,
        "claims": claims,
        "unavailable_sources": missing_sources,
    }
