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
        cov_points = 10 if calibrated_prob is not None else 0
        # 1. DNS (20 pts)
        if dns_status in {"PASSED", "DETECTED", "FAILED"}:
            checks_completed.append("dns")
            cov_points += 20
        else:
            checks_unavailable.append(f"dns ({dns_status.lower()})")

        # 2. TLS (20 pts)
        if tls_status in {"PASSED", "DETECTED", "FAILED"}:
            checks_completed.append("tls")
            cov_points += 20
        else:
            checks_unavailable.append(f"tls ({tls_status.lower()})")

        # 3. Domain registration / RDAP (15 pts)
        if reg_status in {"PASSED", "WARNING", "DETECTED"}:
            checks_completed.append("domain_registration")
            cov_points += 15
        else:
            checks_unavailable.append(f"domain_registration ({reg_status.lower()})")

        # 4. Redirect chain (15 pts)
        if redir_status in {"PASSED", "WARNING", "DETECTED"}:
            checks_completed.append("redirect_chain")
            cov_points += 15
        else:
            checks_unavailable.append(f"redirect_chain ({redir_status.lower()})")

        # 5. Threat intelligence (20 pts weighted by active vs unconfigured feeds)
        total_ti = len(providers_checked) + len(providers_unavailable)
        if intel_status in {"PASSED", "DETECTED", "PARTIAL"} and providers_checked:
            checks_completed.append(f"threat_intelligence ({', '.join(providers_checked)})")
            if total_ti > 0:
                cov_points += max(8, round(20 * (len(providers_checked) / total_ti)))
            else:
                cov_points += 12
        else:
            checks_unavailable.append(f"threat_intelligence ({intel_status.lower()})")

        if providers_unavailable:
            checks_unavailable.extend(providers_unavailable)

        verification_coverage = max(0, min(100, cov_points))
        evidence_confidence = verification_coverage

    # Rule adjustments & critical findings inspection
    critical_or_high_threat = any(
        f.get("verified")
        and str(f.get("severity", "")).lower() in {"critical", "high"}
        and str(f.get("signal_id") or f.get("id") or "") not in {"domain_very_new", "domain_new"}
        for f in finding_list
    )
    tls_problem = any(
        str(f.get("signal_id") or f.get("id") or "")
        in {"tls_untrusted", "tls_expired", "tls_hostname_mismatch", "no_https"}
        for f in finding_list
    ) or (tls_status in {"DETECTED", "FAILED"})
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
        or (
            stage == "FAST_PATH"
            and calibrated_prob is not None
            and calibrated_prob >= allow_threshold
        )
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

    if checks_unavailable:
        confidence_explanation = (
            f"Evidence confidence is {evidence_confidence}% and check coverage is {verification_coverage}%. "
            f"Unavailable / not checked: {'; '.join(checks_unavailable[:5])}."
        )
    else:
        confidence_explanation = (
            f"Evidence confidence is {evidence_confidence}% with {verification_coverage}% live check coverage across all probes."
        )

    return {
        "unified_verdict": unified,
        "threat_risk_score": score,
        "evidence_confidence": evidence_confidence,
        "verification_coverage": verification_coverage,
        "confidence_explanation": confidence_explanation,
        "verdict_reason": reason,
        "checks_completed": checks_completed,
        "checks_unavailable": checks_unavailable,
    }
