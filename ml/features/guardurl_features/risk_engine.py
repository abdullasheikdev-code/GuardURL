"""Centralized, deterministic risk, verdict, confidence, and verification-coverage engine.

Shared by BOTH Quick Scan (fast path / gateway) and Deep Analysis (slow path / aggregator)
so verdict rules, SSRF blocks, evidence separation, and incomplete-verification guards never
contradict each other across endpoints or UI views.
"""

from __future__ import annotations

from typing import Any, Literal

UnifiedVerdict = Literal[
    "BLOCKED",
    "SUSPICIOUS",
    "VERIFICATION_INCOMPLETE",
    "SAFE_TO_VISIT",
]

DEFAULT_SUSPICIOUS_SCORE_100 = 40
DEFAULT_HIGH_RISK_SCORE_100 = 60
DEFAULT_BLOCK_SCORE_100 = 80
_TRANSIENT_NETWORK_ERRORS = frozenset({"timeout", "connection_reset", "network_unreachable"})


def classify_risk_tier(score_100: int) -> dict[str, str]:
    """Canonical 0-100 risk tier table shared across fast path, deep analysis, and UI cards."""
    s = max(0, min(100, int(score_100)))
    if s <= 19:
        return {"risk_tier": "LOW_RISK", "risk_tier_label": "Low Risk"}
    if s <= 39:
        return {"risk_tier": "MODERATE_RISK", "risk_tier_label": "Moderate Risk"}
    if s <= 59:
        return {"risk_tier": "SUSPICIOUS", "risk_tier_label": "Suspicious"}
    if s <= 79:
        return {"risk_tier": "HIGH_RISK", "risk_tier_label": "High Risk"}
    return {"risk_tier": "CRITICAL_RISK", "risk_tier_label": "Critical Risk"}


def normalize_unified_verdict(
    *,
    stage: Literal["FAST_PATH", "DEEP_ANALYSIS"],
    threat_risk_score: int,
    calibrated_prob: float | None = None,
    allow_threshold: float = 0.025,
    block_threshold: float = 0.65,
    is_prohibited_internal: bool = False,
    internal_reason: str | None = None,
    bloom_hit: bool = False,
    policy_override: str | None = None,
    confirmed_malicious_intel: bool = False,
    matched_brand: str | None = None,
    brand_risk_tier: str = "none",
    trusted_root_https: bool = False,
    findings: list[dict[str, Any]] | None = None,
    checks: dict[str, dict[str, Any]] | None = None,
    threat_intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute canonical verdict + separated risk score, evidence confidence, and check coverage.

    Explicit rules (never treat missing/no-match evidence as proof of safety):
      1. Confirmed prohibited internal/SSRF targets -> BLOCKED (score = 100).
      2. Tenant blocklist, Bloom hit, confirmed malicious threat intel, or critical risk -> BLOCKED.
      3. Strong suspicious evidence (risk >= 40, untrusted/failed TLS, suspicious redirect,
         untrusted brand cues, uncertain ML band) -> SUSPICIOUS.
      4. Incomplete verification (required live checks not executed, failed, or unavailable) ->
         VERIFICATION_INCOMPLETE (never SAFE_TO_VISIT).
      5. SAFE_TO_VISIT ONLY when required verification checks executed cleanly with passing state
         and zero blocking/suspicious indicators (or explicit non-internal tenant allowlist).
    """
    finding_list = [f for f in (findings or []) if isinstance(f, dict)]
    checks_map = checks or {}
    ti_map = threat_intel or {}

    dns_info = checks_map.get("dns", {})
    tls_info = checks_map.get("tls", {})
    reg_info = checks_map.get("domain_registration", {})
    redir_info = checks_map.get("redirect_chain", {})
    intel_info = checks_map.get("threat_intelligence", {})

    dns_status = str(dns_info.get("status", "NOT_CHECKED")).upper()
    tls_status = str(tls_info.get("status", "NOT_CHECKED")).upper()
    reg_status = str(reg_info.get("status", "NOT_CHECKED")).upper()
    redir_status = str(redir_info.get("status", "NOT_CHECKED")).upper()
    intel_status = str(intel_info.get("status", "NOT_CHECKED")).upper()

    providers_checked = [str(p) for p in (ti_map.get("providers_checked") or [])]
    providers_unavailable = [str(p) for p in (ti_map.get("providers_unavailable") or [])]

    checks_completed: list[str] = []
    checks_unavailable: list[str] = []

    infra_checks_total = 4
    infra_checks_completed = 0
    total_ti = len(providers_checked) + len(providers_unavailable)
    threat_feeds_total = total_ti if total_ti > 0 else 6
    threat_feeds_checked = len(providers_checked)
    threat_feeds_pct = round(100 * threat_feeds_checked / threat_feeds_total) if threat_feeds_total > 0 else 0

    if stage == "FAST_PATH":
        checks_completed.append("lexical_ml" if calibrated_prob is not None else "url_structure")
        if bloom_hit:
            checks_completed.append("bloom_filter")
        else:
            checks_completed.append("bloom_screen")
        checks_unavailable.extend(
            [
                "dns (not run in Quick Scan)",
                "tls (not run in Quick Scan)",
                "domain_registration (not run in Quick Scan)",
                "redirect_chain (not run in Quick Scan)",
                "threat_intelligence (live feeds require Deep Analysis)",
            ]
        )
        verification_coverage = 20 if calibrated_prob is not None else 10
        evidence_confidence = 85 if (bloom_hit or is_prohibited_internal or policy_override) else (
            75 if trusted_root_https else (65 if threat_risk_score >= 70 else 28)
        )
    else:
        lex_done = 1.0 if calibrated_prob is not None else 0.0
        infra_units = 0.0

        # 1. DNS (1 unit)
        if dns_status in {"PASSED", "DETECTED", "FAILED"}:
            checks_completed.append("dns")
            infra_units += 1.0
            infra_checks_completed += 1
        else:
            checks_unavailable.append(f"dns ({dns_status.lower()})")

        # 2. TLS (1 unit when verified/detected; 0.7 when refused; 0 when timed out / network reset)
        tls_error_kind = str(tls_info.get("error_kind") or "").lower()
        tls_network_blocked = tls_status == "FAILED" and tls_error_kind in _TRANSIENT_NETWORK_ERRORS
        if tls_status in {"PASSED", "DETECTED"}:
            checks_completed.append("tls")
            infra_units += 1.0
            infra_checks_completed += 1
        elif tls_status == "FAILED" and not tls_network_blocked:
            checks_completed.append("tls")
            infra_units += 0.7
            infra_checks_completed += 1
        else:
            checks_unavailable.append(f"tls ({tls_error_kind or tls_status.lower()})")

        # 3. Domain registration / RDAP (1 unit)
        if reg_status in {"PASSED", "WARNING", "DETECTED"}:
            checks_completed.append("domain_registration")
            infra_units += 1.0
            infra_checks_completed += 1
        else:
            checks_unavailable.append(f"domain_registration ({reg_status.lower()})")

        # 4. Redirect chain (1 unit)
        if redir_status in {"PASSED", "WARNING", "DETECTED"}:
            checks_completed.append("redirect_chain")
            infra_units += 1.0
            infra_checks_completed += 1
        else:
            checks_unavailable.append(f"redirect_chain ({redir_status.lower()})")

        # 5. Threat intelligence: each individual feed counts equally in the denominator
        # so unconfigured/unavailable feeds reduce coverage proportionally instead of hiding behind 83%.
        ti_denom = total_ti if total_ti > 0 else 1
        ti_units = 0.0
        if intel_status in {"PASSED", "DETECTED", "PARTIAL"} and providers_checked:
            checks_completed.append(f"threat_intelligence ({', '.join(providers_checked)})")
            ti_units = float(len(providers_checked))
        else:
            checks_unavailable.append(f"threat_intelligence ({intel_status.lower()})")

        if providers_unavailable:
            checks_unavailable.extend(providers_unavailable)

        total_units = 1.0 + float(infra_checks_total) + float(ti_denom)
        done_units = lex_done + infra_units + ti_units
        verification_coverage = max(0, min(100, round(100.0 * done_units / total_units)))
        confidence_factor = 1.0
        if intel_status == "PARTIAL":
            confidence_factor *= 0.85
        if tls_network_blocked or redir_status in {"UNAVAILABLE", "FAILED"}:
            confidence_factor *= 0.90
        evidence_confidence = max(0, min(100, round(verification_coverage * confidence_factor)))

    # Rule adjustments & critical findings inspection
    critical_or_high_threat = any(
        f.get("verified")
        and str(f.get("severity", "")).lower() in {"critical", "high"}
        and str(f.get("signal_id") or f.get("id") or "") not in {"domain_very_new", "domain_new"}
        for f in finding_list
    )
    tls_error_kind_check = str(tls_info.get("error_kind") or "").lower()
    tls_confirmed_defect = (
        tls_status == "DETECTED"
        or (tls_status == "FAILED" and tls_error_kind_check not in _TRANSIENT_NETWORK_ERRORS)
    )
    tls_problem = any(
        str(f.get("signal_id") or f.get("id") or "")
        in {"tls_untrusted", "tls_expired", "tls_hostname_mismatch", "no_https", "tls_handshake_error"}
        for f in finding_list
    ) or tls_confirmed_defect
    redirect_private = any(
        str(f.get("signal_id") or f.get("id") or "") == "redirect_to_untrusted"
        for f in finding_list
    ) or bool(dns_status == "DETECTED")
    redirect_cross = any(
        str(f.get("signal_id") or f.get("id") or "") == "suspicious_redirect_chain"
        for f in finding_list
    )
    dns_failed = dns_status == "FAILED"
    newly_registered = reg_status == "WARNING" or any(
        str(f.get("signal_id") or f.get("id") or "") == "domain_very_new"
        for f in finding_list
    )

    score = max(0, min(100, int(threat_risk_score)))

    # ------------------------------------------------------------------ Verdict Decision Hierarchy
    if is_prohibited_internal or redirect_private:
        score = 100
        unified: UnifiedVerdict = "BLOCKED"
        evidence_confidence = max(evidence_confidence, 96)
        reason = (
            internal_reason
            or "Destination resolves to a prohibited internal, loopback, private, or cloud-metadata address (SSRF guard)."
        )
    elif policy_override == "TENANT_BLOCKLIST":
        score = max(score, 95)
        unified = "BLOCKED"
        evidence_confidence = max(evidence_confidence, 95)
        reason = "Blocked by your organization's tenant blocklist policy before connecting."
    elif bloom_hit:
        score = max(score, 99)
        unified = "BLOCKED"
        evidence_confidence = max(evidence_confidence, 98)
        reason = "Matched confirmed malicious URL index (RedisBloom known-bad list)."
    elif confirmed_malicious_intel:
        score = max(score, 85)
        unified = "BLOCKED"
        evidence_confidence = max(evidence_confidence, 90)
        reason = "Confirmed malicious by active threat intelligence feed(s)."
    elif (matched_brand and score >= 70) or score >= DEFAULT_BLOCK_SCORE_100 or (
        stage == "FAST_PATH"
        and calibrated_prob is not None
        and calibrated_prob >= block_threshold
        and brand_risk_tier in {"high", "medium"}
    ):
        unified = "BLOCKED"
        evidence_confidence = max(evidence_confidence, 82)
        reason = (
            f"Critical phishing or brand impersonation threat detected ({score}/100)."
        )
    elif policy_override == "TENANT_ALLOWLIST":
        unified = "SAFE_TO_VISIT"
        evidence_confidence = max(evidence_confidence, 80)
        reason = "Explicitly permitted by your organization's tenant allowlist policy."
    elif (
        score >= DEFAULT_SUSPICIOUS_SCORE_100
        or tls_problem
        or redirect_cross
        or brand_risk_tier in {"high", "medium"}
        or critical_or_high_threat
    ):
        unified = "SUSPICIOUS"
        if tls_problem and score < DEFAULT_SUSPICIOUS_SCORE_100:
            reason = "TLS certificate validation failed or site lacks trusted HTTPS; manual review advised."
        elif redirect_cross:
            reason = "Cross-domain redirect chain detected; review destination before authenticating."
        elif brand_risk_tier in {"high", "medium"}:
            reason = "Potential brand reference outside official domain structure; verify authenticity."
        else:
            reason = f"Elevated or mixed threat indicators detected ({score}/100); review advised before proceeding."
    elif stage == "FAST_PATH":
        # Requirement #3: Quick Scan only performs lexical ML + Bloom screening;
        # without DNS, TLS, redirect, and live TI verification, unknown sites are NEVER SAFE_TO_VISIT.
        unified = "VERIFICATION_INCOMPLETE"
        if trusted_root_https:
            reason = (
                "Reputable HTTPS platform domain in fast lexical screening; run Deep Analysis to confirm live "
                "TLS chain, registration, redirect path, and threat-intel feeds."
            )
        else:
            reason = (
                "Fast lexical scan found no immediate phishing cues, but live DNS, TLS certificate, "
                "domain registration, redirect chain, and threat-intel checks have not run yet."
            )
    elif newly_registered:
        unified = "VERIFICATION_INCOMPLETE"
        reason = (
            "Domain was registered recently (<30 days). No malicious indicators were found, "
            "but newly registered domains are not automatically certified SAFE TO VISIT."
        )
    else:
        # DEEP_ANALYSIS Safe Verdict Guard:
        # Require DNS=PASSED, TLS=PASSED, Redirect=PASSED, ThreatIntel=PASSED (with >=1 active provider),
        # Domain Registration=PASSED (or not failed/missing), and zero unresolved errors.
        required_deep_passed = (
            dns_status == "PASSED"
            and tls_status == "PASSED"
            and redir_status == "PASSED"
            and intel_status == "PASSED"
            and bool(providers_checked)
            and reg_status == "PASSED"
            and not dns_failed
            and score < 20
        )
        if required_deep_passed:
            unified = "SAFE_TO_VISIT"
            reason = (
                f"All required live verification checks passed (DNS, valid HTTPS TLS, {reg_info.get('detail') or 'established domain'}, "
                f"clean redirect chain, and active threat feeds: {', '.join(providers_checked)}) with low threat risk ({score}/100)."
            )
        else:
            unified = "VERIFICATION_INCOMPLETE"
            missing_desc = ", ".join(checks_unavailable[:5]) if checks_unavailable else "incomplete check coverage"
            reason = (
                f"Cannot certify SAFE TO VISIT because required verification did not fully pass ({missing_desc}). "
                "Missing or unavailable checks are never treated as proof of safety."
            )

    breakdown_prefix = (
        f"Infrastructure Checks: {infra_checks_completed}/{infra_checks_total} · "
        f"Threat Feeds: {threat_feeds_checked}/{threat_feeds_total} ({threat_feeds_pct}%). "
        if stage == "DEEP_ANALYSIS"
        else ""
    )
    if checks_unavailable:
        confidence_explanation = (
            f"{breakdown_prefix}"
            f"Overall Check Coverage is {verification_coverage}% and Evidence Confidence is {evidence_confidence}%. "
            f"Unavailable / not checked: {'; '.join(checks_unavailable[:5])}."
        )
    else:
        confidence_explanation = (
            f"{breakdown_prefix}"
            f"Evidence confidence is {evidence_confidence}% with {verification_coverage}% live check coverage across all probes."
        )

    tier_meta = classify_risk_tier(score)
    return {
        "unified_verdict": unified,
        "threat_risk_score": score,
        "risk_tier": tier_meta["risk_tier"],
        "risk_tier_label": tier_meta["risk_tier_label"],
        "evidence_confidence": evidence_confidence,
        "verification_coverage": verification_coverage,
        "infra_checks_completed": infra_checks_completed,
        "infra_checks_total": infra_checks_total,
        "threat_feeds_checked": threat_feeds_checked,
        "threat_feeds_total": threat_feeds_total,
        "threat_feeds_pct": threat_feeds_pct,
        "confidence_explanation": confidence_explanation,
        "verdict_reason": reason,
        "checks_completed": checks_completed,
        "checks_unavailable": checks_unavailable,
    }
