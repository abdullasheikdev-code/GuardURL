"""Explainable, deterministic risk aggregation and score-provenance engine for GuardURL.

Separates three distinct measurements (Part 3):
  1. ``threat_risk_score`` (0-100): deterministic weighted evidence risk index.
  2. ``model_probability`` (0-1 | None): validated calibrated ML fast-path probability only.
  3. ``detection_confidence`` (0-100): evidence coverage and source reliability score.

Key invariants:
  * Domain age (even 26+ years) NEVER applies a negative risk discount.
  * Duplicate signal IDs never stack/inflate scores.
  * Confirmed malicious threat intelligence is never overridden by clean responses elsewhere.
  * Missing/unavailable probes never convert into zero-risk safety proof; low coverage yields
    ``INSUFFICIENT_EVIDENCE`` (mapped to ``UNKNOWN`` on the v1 Kafka event schema).
"""

from __future__ import annotations

import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_ML_FEATURES_ROOT = Path(__file__).resolve().parents[3] / "ml" / "features"
if _ML_FEATURES_ROOT.exists() and str(_ML_FEATURES_ROOT) not in sys.path:
    sys.path.insert(0, str(_ML_FEATURES_ROOT))

from guardurl_features.risk_engine import classify_risk_tier, normalize_unified_verdict  # noqa: E402

RULE_VERSION = "aggregator-rules-2.0"
SCHEMA_VERSION = "1.0.0"

SIGNAL_WEIGHTS = {"critical": 0.35, "high": 0.20, "medium": 0.08, "low": 0.03, "positive": -0.02, "info": 0.0}
BRAND_IMPERSONATION_WEIGHT = 0.35
MALICIOUS_THRESHOLD = 0.90
PHISHING_THRESHOLD = 0.80
SUSPICIOUS_THRESHOLD = 0.45
MAX_WAIT_SECONDS = 120.0

# Established domains can be compromised; age-only positive labels never reduce threat risk.
_AGE_CONTEXT_ONLY_IDS = frozenset({"domain_established", "domain_aged", "old_domain"})

_DEFAULT_SIGNAL_CATEGORIES: dict[str, str] = {
    "threat_intel_malicious": "threat_intel",
    "urlhaus_listed": "malware",
    "phishtank_listed": "phishing",
    "openphish_listed": "phishing",
    "gsb_listed": "threat_intel",
    "virustotal_malicious": "threat_intel",
    "domain_very_new": "domain_reputation",
    "domain_new": "domain_reputation",
    "domain_established": "domain_reputation",
    "whois_unavailable": "data_availability",
    "rdap_unavailable": "data_availability",
    "dns_unresolved": "dns_reputation",
    "internal_target": "url_structure",
    "tls_untrusted": "tls_security",
    "tls_expired": "tls_security",
    "tls_hostname_mismatch": "tls_security",
    "tls_fresh": "tls_security",
    "tls_valid": "tls_security",
    "no_https": "tls_security",
    "suspicious_redirect_chain": "redirect_behavior",
    "redirect_to_untrusted": "redirect_behavior",
    "typosquat_detected": "brand_impersonation",
    "homograph_detected": "brand_impersonation",
    "brand_impersonation": "brand_impersonation",
}

_SOURCE_RELIABILITY: dict[str, int] = {
    "urlhaus": 95,
    "phishtank": 95,
    "openphish": 92,
    "google_safe_browsing": 95,
    "virustotal": 92,
    "tls_handshake": 90,
    "dns_resolver": 88,
    "rdap_registry": 85,
    "whois_port43": 75,
    "redirect_inspector": 85,
    "vision_clip": 82,
    "lightgbm_onnx": 72,
    "enrichment": 80,
}


@dataclass(frozen=True, slots=True)
class RiskBandConfig:
    """Configurable 0-100 risk classification cutoffs (Part 3.4)."""

    low_max: int = int(os.environ.get("GUARDURL_BAND_LOW_MAX", "19"))
    moderate_max: int = int(os.environ.get("GUARDURL_BAND_MODERATE_MAX", "39"))
    suspicious_max: int = int(os.environ.get("GUARDURL_BAND_SUSPICIOUS_MAX", "59"))
    high_max: int = int(os.environ.get("GUARDURL_BAND_HIGH_MAX", "79"))


DEFAULT_BANDS = RiskBandConfig()


def classify_risk_band(score_100: int, bands: RiskBandConfig = DEFAULT_BANDS) -> str:
    if score_100 <= bands.low_max:
        return "LOW_RISK"
    if score_100 <= bands.moderate_max:
        return "MODERATE_RISK"
    if score_100 <= bands.suspicious_max:
        return "SUSPICIOUS"
    if score_100 <= bands.high_max:
        return "HIGH_RISK"
    return "CRITICAL_RISK"


@dataclass(slots=True)
class ScanContext:
    """Everything known about one scan while the slow path is in flight."""

    tenant_id: str
    scan_id: str
    url_hash: str
    trace_id: str
    raw_url: str
    normalized_host: str
    fast_verdict: str
    fast_score: float
    lexical_features: dict[str, Any]
    created_monotonic: float = field(default_factory=time.monotonic)
    enrichment: dict[str, Any] | None = None
    shap_explanation: dict[str, Any] | None = None
    sandbox: dict[str, Any] | None = None
    vision: dict[str, Any] | None = None
    threat_intel: dict[str, Any] | None = None
    model_calibrated: bool = True
    quick_findings: list[dict[str, Any]] | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.scan_id)


def _normalize_signal_entry(
    raw: dict[str, Any],
    *,
    now_iso: str,
    default_source: str = "enrichment",
) -> dict[str, Any]:
    sig_id = str(raw.get("id") or raw.get("signal_id") or "unknown_signal")
    severity = str(raw.get("severity") or "info").lower()
    source = str(raw.get("source") or default_source)
    category = str(raw.get("category") or _DEFAULT_SIGNAL_CATEGORIES.get(sig_id, "domain_reputation"))
    evidence = str(raw.get("evidence") or raw.get("detail") or raw.get("title") or sig_id)
    verified = bool(raw.get("verified", severity in {"high", "critical", "positive"} and source != "heuristic"))
    conf = int(raw.get("confidence", _SOURCE_RELIABILITY.get(source, 70)))
    conf = max(0, min(100, conf))
    freshness = int(raw.get("freshness_seconds", 0))
    ts = str(raw.get("timestamp") or now_iso)

    return {
        "signal_id": sig_id,
        "id": sig_id,
        "category": category,
        "severity": severity,
        "confidence": conf,
        "evidence": evidence,
        "title": str(raw.get("title") or sig_id.replace("_", " ").title()),
        "detail": str(raw.get("detail") or evidence),
        "source": source,
        "timestamp": ts,
        "freshness_seconds": freshness,
        "verified": verified,
        "risk_contribution": 0.0,
    }


def _deduplicate_findings(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the highest-confidence verified entry per canonical signal_id."""
    best_by_id: dict[str, dict[str, Any]] = {}
    for entry in entries:
        key = entry["signal_id"]
        prev = best_by_id.get(key)
        if prev is None:
            best_by_id[key] = entry
            continue
        prev_rank = (1 if prev["verified"] else 0, prev["confidence"])
        curr_rank = (1 if entry["verified"] else 0, entry["confidence"])
        if curr_rank > prev_rank:
            best_by_id[key] = entry
    return list(best_by_id.values())


def _compute_detection_confidence(ctx: ScanContext, findings: list[dict[str, Any]]) -> int:
    """Measure independent evidence coverage (0-100), completely separate from accuracy."""
    points = 0
    if ctx.model_calibrated and 0.0 <= ctx.fast_score <= 1.0:
        points += 15  # calibrated lexical ML baseline

    enr = ctx.enrichment or {}
    if (enr.get("dns") or {}).get("status") in {"ok", "failed", "blocked"}:
        points += 20
    if (enr.get("tls") or {}).get("status") == "ok":
        points += 20
    elif (enr.get("tls") or {}).get("status") in {"failed"}:
        points += 10
    if (enr.get("whois") or {}).get("status") == "ok" or (enr.get("rdap") or {}).get("status") == "ok":
        points += 15

    intel = ctx.threat_intel or (enr.get("threat_intel") if isinstance(enr.get("threat_intel"), dict) else None)
    if intel:
        checked = intel.get("providers_checked") or []
        if checked:
            points += min(20, len(checked) * 7)

    if ctx.sandbox and (ctx.sandbox.get("http_status") is not None or ctx.sandbox.get("screenshot_s3_key")):
        points += 10
    if ctx.vision and ctx.vision.get("matched_brand"):
        points += 10

    if any(f["verified"] and f["category"] in {"threat_intel", "malware", "phishing"} for f in findings):
        points = max(points, 80)

    return max(0, min(100, points))


def _build_score_diff(
    *,
    initial_score_100: int,
    final_score_100: int,
    quick_findings: list[dict[str, Any]] | None,
    final_findings: list[dict[str, Any]],
    initial_verdict: str,
    final_verdict: str,
    why_parts: list[str],
) -> dict[str, Any]:
    prev_map = {
        str(f.get("signal_id") or f.get("id")): f
        for f in (quick_findings or [])
        if (f.get("signal_id") or f.get("id"))
    }
    curr_map = {f["signal_id"]: f for f in final_findings}

    added = [
        {
            "signal_id": f["signal_id"],
            "severity": f["severity"],
            "source": f["source"],
            "risk_contribution": f["risk_contribution"],
            "evidence": f["evidence"],
        }
        for sid, f in curr_map.items()
        if sid not in prev_map
    ]
    removed = [
        {
            "signal_id": sid,
            "severity": pf.get("severity", "info"),
            "source": pf.get("source", "quick_scan"),
        }
        for sid, pf in prev_map.items()
        if sid not in curr_map
    ]
    changed = [
        {
            "signal_id": sid,
            "previous_contribution": float(prev_map[sid].get("risk_contribution", 0.0)),
            "new_contribution": float(f["risk_contribution"]),
            "source": f["source"],
        }
        for sid, f in curr_map.items()
        if sid in prev_map
        and float(prev_map[sid].get("risk_contribution", 0.0)) != float(f["risk_contribution"])
    ]

    delta_100 = final_score_100 - initial_score_100
    if not why_parts:
        if delta_100 == 0:
            summary = f"Score stayed at {final_score_100}/100 ({final_verdict}); no decisive new risk changes found."
        elif delta_100 > 0:
            summary = f"Score increased from {initial_score_100} to {final_score_100} due to corroborating risk findings."
        else:
            summary = (
                f"Score decreased from {initial_score_100} to {final_score_100} after completing live checks "
                "with no confirmed malware or impersonation signals."
            )
    else:
        summary = " ".join(why_parts)

    return {
        "initial_score": initial_score_100,
        "final_score": final_score_100,
        "delta": delta_100,
        "initial_verdict": initial_verdict,
        "final_verdict": final_verdict,
        "added_findings": added,
        "removed_findings": removed,
        "changed_findings": changed,
        "why_changed": summary,
    }


def decide(ctx: ScanContext, *, bands: RiskBandConfig = DEFAULT_BANDS) -> dict[str, Any]:
    """Deterministically compute threat_risk_score (0-100), model_probability, confidence, and findings."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    base_prob = min(1.0, max(0.0, float(ctx.fast_score)))
    initial_score_100 = int(round(base_prob * 100))

    raw_signals: list[dict[str, Any]] = []
    for signal in (ctx.enrichment or {}).get("signals", []):
        if isinstance(signal, dict):
            raw_signals.append(_normalize_signal_entry(signal, now_iso=now_iso, default_source="enrichment"))

    # Optional threat-intel matches injected explicitly or attached inside enrichment
    intel_block = ctx.threat_intel or (ctx.enrichment or {}).get("threat_intel")
    confirmed_malicious_intel = False
    if isinstance(intel_block, dict):
        for hit in intel_block.get("findings", []):
            if isinstance(hit, dict):
                norm = _normalize_signal_entry(hit, now_iso=now_iso, default_source=str(hit.get("source") or "threat_intel"))
                raw_signals.append(norm)
                if norm["severity"] in {"critical", "high"} and norm.get("verified"):
                    confirmed_malicious_intel = True

    brand = None
    if ctx.vision and ctx.vision.get("matched_brand") and not ctx.vision.get("is_official_domain"):
        brand = str(ctx.vision["matched_brand"])
        raw_signals.append(
            _normalize_signal_entry(
                {
                    "id": "brand_impersonation",
                    "category": "brand_impersonation",
                    "severity": "critical",
                    "title": f"Visual brand impersonation ({brand})",
                    "detail": f"Rendered page resembles {brand} outside its official domain.",
                    "source": "vision_clip",
                    "confidence": int(round(float(ctx.vision.get("similarity") or 0.9) * 100)),
                    "verified": True,
                },
                now_iso=now_iso,
                default_source="vision_clip",
            )
        )

    findings = _deduplicate_findings(raw_signals)
    has_negative_findings = any(
        f["severity"] in {"critical", "high", "medium"} for f in findings
    ) or confirmed_malicious_intel or (brand is not None)

    # Young domains in isolation should remain contextual/moderate unless accompanied by
    # another corroborating indicator (TLS failure, threat intel, brand cue, high ML risk).
    corroborating_risk_count = sum(
        1
        for f in findings
        if f["signal_id"] not in {"domain_very_new", "domain_new"}
        and f["severity"] in {"critical", "high", "medium"}
    )
    if base_prob >= 0.40 or brand is not None or confirmed_malicious_intel:
        corroborating_risk_count += 1

    adjustments: list[dict[str, Any]] = []
    why_parts: list[str] = []

    for f in findings:
        sig_id = f["signal_id"]
        sev = f["severity"]
        weight = 0.0

        if sig_id in _AGE_CONTEXT_ONLY_IDS:
            # Part 3.3: Established domain age never subtracts risk
            weight = 0.0
        elif sig_id == "domain_very_new":
            # Contextual caution alone; escalates when corroborated or base risk elevated
            weight = SIGNAL_WEIGHTS["high"] if corroborating_risk_count >= 1 else 0.06
        elif sig_id == "tls_fresh":
            # Short-lived CAs (e.g. Let's Encrypt 90-day certs) routinely rotate every ~60d.
            # Never apply tls_fresh penalty alone; only flag when corroborated by domain <30d or other risk cues.
            tls_corroborators = sum(
                1
                for other in findings
                if other["signal_id"] != "tls_fresh"
                and (
                    other["signal_id"] in {"domain_very_new", "tls_untrusted", "tls_expired", "tls_hostname_mismatch"}
                    or other["severity"] in {"critical", "high", "medium"}
                )
            )
            if base_prob >= 0.40 or brand is not None or confirmed_malicious_intel:
                tls_corroborators += 1
            if tls_corroborators >= 1:
                weight = SIGNAL_WEIGHTS["medium"]
                if "short-lived" not in f["detail"].lower():
                    f["detail"] = (
                        f"{f['detail']} Weighted (+8.0 pts) only because other suspicious indicators or new domain age corroborated it."
                    )
            else:
                weight = 0.0
                f["severity"] = "info"
                f["title"] = "Recent TLS certificate renewal (routine)"
                f["detail"] = (
                    "Recently issued TLS certificate carries +0.0 risk penalty alone "
                    "(standard 90-day CA renewals such as Let's Encrypt are normal for legitimate sites)."
                )
        elif sig_id == "brand_impersonation":
            weight = BRAND_IMPERSONATION_WEIGHT
        else:
            weight = SIGNAL_WEIGHTS.get(sev, 0.0)

        # Conflict rule: positive signals never discount when ANY risk indicator or impersonation is present
        if weight < 0 and (has_negative_findings or base_prob > 0.20):
            weight = 0.0

        f["risk_contribution"] = round(weight * 100.0, 2)
        if weight != 0.0:
            adjustments.append(
                {
                    "source": f["source"],
                    "id": sig_id,
                    "delta": round(weight, 4),
                    "confidence": f["confidence"],
                }
            )
            sign = "+" if weight > 0 else ""
            why_parts.append(f"{sig_id} ({sign}{round(weight * 100.0, 1)} pts from {f['source']}).")

    total_delta = sum(a["delta"] for a in adjustments)
    score = min(1.0, max(0.0, base_prob + total_delta))

    # Confirmed prohibited internal destination -> immediate SSRF block
    internal_target = any(f["signal_id"] in {"internal_target", "redirect_to_untrusted"} for f in findings)
    if internal_target:
        score = 1.0
        why_parts.append("Blocked prohibited internal/private target or SSRF redirect (100/100).")

    # Confirmed threat intelligence overrides benign guesses cleanly
    if confirmed_malicious_intel and score < 0.85:
        score = 0.85
        why_parts.append("Confirmed malicious threat intelligence enforced >=85/100 critical floor.")

    # Deep Verification Heuristic-Prior Reconciliation:
    # If Fast Path flagged an unknown non-Tranco domain solely from TLD/lexical uncertainty (0.20..0.65)
    # with ZERO brand, keyword, IP, punycode, HTML-credential, redirect, TLS, or TI threat indicators,
    # AND live verification proved DNS, TLS, >=60d domain age, clean redirects, and active TI feeds:
    enr_dict = ctx.enrichment if isinstance(ctx.enrichment, dict) else {}
    raw_checks = enr_dict.get("checks") if isinstance(enr_dict.get("checks"), dict) else None
    if raw_checks is None and enr_dict:
        # Derive check status strictly from explicit probe statuses (never infer unexecuted passes)
        dns_s = str((enr_dict.get("dns") or {}).get("status", "skipped")).lower()
        tls_d = enr_dict.get("tls") or {}
        tls_s = str(tls_d.get("status", "skipped")).lower()
        who_s = str((enr_dict.get("whois") or {}).get("status", "skipped")).lower()
        red_s = str((enr_dict.get("redirects") or {}).get("status", "NOT_CHECKED")).upper()
        ti_d = intel_block if isinstance(intel_block, dict) else {}
        ti_checked_list = list(ti_d.get("providers_checked") or [])
        ti_unavail_list = list(ti_d.get("providers_unavailable") or [])
        if ti_d.get("confirmed_malicious"):
            ti_status_fallback = "DETECTED"
        elif not ti_checked_list:
            ti_status_fallback = "UNAVAILABLE"
        elif ti_unavail_list and len(ti_checked_list) <= len(ti_unavail_list):
            ti_status_fallback = "PARTIAL"
        else:
            ti_status_fallback = "PASSED"

        raw_checks = {
            "dns": {"status": "BLOCKED" if dns_s == "blocked" else ("PASSED" if dns_s == "ok" else ("FAILED" if dns_s == "failed" else "NOT_CHECKED"))},
            "tls": {
                "status": "PASSED" if tls_s == "ok" and tls_d.get("verified", True) else ("DETECTED" if tls_s == "ok" else ("FAILED" if tls_s == "failed" else "NOT_CHECKED")),
                "error_kind": tls_d.get("error_kind"),
            },
            "domain_registration": {"status": "PASSED" if who_s == "ok" else ("UNAVAILABLE" if who_s == "unavailable" else "NOT_CHECKED")},
            "redirect_chain": {"status": red_s},
            "threat_intelligence": {"status": ti_status_fallback},
        }

    lex = ctx.lexical_features or {}
    clean_lexical_structure = (
        float(lex.get("is_ip_host", 0)) == 0.0
        and float(lex.get("is_punycode", 0)) == 0.0
        and float(lex.get("has_at_symbol", 0)) == 0.0
        and float(lex.get("brand_in_subdomain_or_path", 0)) == 0.0
        and float(lex.get("suspicious_keyword_count", 0)) == 0.0
    )
    age_days = (enr_dict.get("whois") or {}).get("domain_age_days")
    ti_status_upper = str((raw_checks.get("threat_intelligence") or {}).get("status", "")).upper() if raw_checks else ""
    ti_checked_ok = bool((intel_block or {}).get("providers_checked")) if isinstance(intel_block, dict) else False
    core_transport_and_intel_passed = bool(raw_checks) and (
        all(
            str((raw_checks.get(k) or {}).get("status", "")).upper() == "PASSED"
            for k in ("dns", "tls", "redirect_chain")
        )
        and (
            ti_status_upper == "PASSED"
            or (ti_status_upper == "PARTIAL" and ti_checked_ok and not confirmed_malicious_intel)
        )
    )
    reg_check_status = str((raw_checks.get("domain_registration") or {}).get("status", "")).upper() if raw_checks else ""
    reg_clean_for_recon = (
        (reg_check_status == "PASSED" and isinstance(age_days, int) and age_days >= 60)
        or reg_check_status == "UNAVAILABLE"
    )
    if (
        not internal_target
        and not confirmed_malicious_intel
        and brand is None
        and not has_negative_findings
        and core_transport_and_intel_passed
        and reg_clean_for_recon
        and clean_lexical_structure
        and 0.20 <= base_prob <= 0.65
        and score > 0.16
    ):
        if ti_status_upper == "PASSED" and reg_check_status == "PASSED":
            target_score = 0.14
        elif reg_check_status == "PASSED":
            target_score = 0.16
        else:
            target_score = 0.18
        recon_delta = round(target_score - score, 4)
        score = target_score
        adjustments.append(
            {
                "source": "deep_verification_reconciliation",
                "id": "deep_verification_reconciled",
                "delta": recon_delta,
                "confidence": 88 if (ti_status_upper == "PASSED" and reg_check_status == "PASSED") else 72,
            }
        )
        age_note = f"{age_days}-day registered domain, " if isinstance(age_days, int) else ""
        why_parts.append(
            f"Deep verification proved live DNS, valid TLS, {age_note}"
            "clean redirects/HTML, and active threat feeds with zero matches; lexical TLD/subdomain prior superseded "
            f"({round(recon_delta * 100.0, 1)} pts)."
        )

    threat_risk_score = int(round(score * 100))
    risk_band = classify_risk_band(threat_risk_score, bands)
    detection_confidence = _compute_detection_confidence(ctx, findings)

    unified = normalize_unified_verdict(
        stage="DEEP_ANALYSIS",
        threat_risk_score=threat_risk_score,
        calibrated_prob=round(base_prob, 6) if ctx.model_calibrated else None,
        is_prohibited_internal=internal_target,
        confirmed_malicious_intel=confirmed_malicious_intel,
        matched_brand=brand,
        findings=findings,
        checks=raw_checks,
        threat_intel=intel_block if isinstance(intel_block, dict) else None,
    )
    threat_risk_score = unified["threat_risk_score"]
    score = round(threat_risk_score / 100.0, 6)
    risk_band = classify_risk_band(threat_risk_score, bands)
    if unified["checks_completed"]:
        # Combine evidence reliability and live check coverage smoothly
        detection_confidence = max(detection_confidence, unified["evidence_confidence"])

    evidence_seen = bool(ctx.enrichment) or bool(ctx.sandbox) or bool(ctx.vision) or bool(intel_block)
    probes = [
        (ctx.enrichment or {}).get(name, {}).get("status") for name in ("dns", "tls", "whois")
    ]
    all_probes_failed = bool(ctx.enrichment) and not any(p == "ok" for p in probes)

    insufficient = (
        not evidence_seen
        or (all_probes_failed and 0.30 <= base_prob <= 0.70 and not brand and not confirmed_malicious_intel and not internal_target)
        or (detection_confidence < 25 and not confirmed_malicious_intel and brand is None and threat_risk_score < 80)
    )

    if internal_target:
        verdict = "MALICIOUS"
        classification = "CRITICAL_RISK"
    elif insufficient:
        verdict = "UNKNOWN"
        classification = "INSUFFICIENT_EVIDENCE"
    elif brand and score >= PHISHING_THRESHOLD:
        verdict = "PHISHING"
        classification = risk_band
    elif score >= MALICIOUS_THRESHOLD or confirmed_malicious_intel:
        verdict = "MALICIOUS" if not brand else "PHISHING"
        classification = risk_band
    elif score >= PHISHING_THRESHOLD:
        verdict = "PHISHING"
        classification = risk_band
    elif score >= SUSPICIOUS_THRESHOLD or unified["unified_verdict"] == "SUSPICIOUS":
        verdict = "SUSPICIOUS"
        classification = risk_band
    elif unified["unified_verdict"] == "VERIFICATION_INCOMPLETE" and all_probes_failed:
        verdict = "UNKNOWN"
        classification = "INSUFFICIENT_EVIDENCE"
    else:
        verdict = "BENIGN"
        classification = risk_band

    score_diff = _build_score_diff(
        initial_score_100=initial_score_100,
        final_score_100=threat_risk_score,
        quick_findings=ctx.quick_findings,
        final_findings=findings,
        initial_verdict=ctx.fast_verdict,
        final_verdict=verdict,
        why_parts=why_parts,
    )

    return {
        "verdict": verdict,
        "unified_verdict": unified["unified_verdict"],
        "verdict_reason": unified["verdict_reason"],
        "classification": classification,
        "risk_tier": unified.get("risk_tier") or classify_risk_tier(threat_risk_score)["risk_tier"],
        "risk_tier_label": unified.get("risk_tier_label") or classify_risk_tier(threat_risk_score)["risk_tier_label"],
        "risk_score": round(score, 6),
        "threat_risk_score": threat_risk_score,
        "model_probability": round(base_prob, 6) if ctx.model_calibrated else None,
        "detection_confidence": detection_confidence,
        "evidence_confidence": unified["evidence_confidence"],
        "verification_coverage": unified["verification_coverage"],
        "infra_checks_completed": unified.get("infra_checks_completed", 0),
        "infra_checks_total": unified.get("infra_checks_total", 4),
        "threat_feeds_checked": unified.get("threat_feeds_checked", 0),
        "threat_feeds_total": unified.get("threat_feeds_total", 0),
        "threat_feeds_pct": unified.get("threat_feeds_pct", 0),
        "confidence_explanation": unified["confidence_explanation"],
        "checks_completed": unified["checks_completed"],
        "checks_unavailable": unified["checks_unavailable"],
        "risk_band": risk_band,
        "matched_brand": brand,
        "findings": findings,
        "score_diff": score_diff,
        "decision": {
            "rule_version": RULE_VERSION,
            "fast_path_verdict": ctx.fast_verdict,
            "fast_path_score": round(base_prob, 6),
            "unified_verdict": unified["unified_verdict"],
            "verdict_reason": unified["verdict_reason"],
            "threat_risk_score": threat_risk_score,
            "model_probability": round(base_prob, 6) if ctx.model_calibrated else None,
            "detection_confidence": detection_confidence,
            "evidence_confidence": unified["evidence_confidence"],
            "verification_coverage": unified["verification_coverage"],
            "infra_checks_completed": unified.get("infra_checks_completed", 0),
            "infra_checks_total": unified.get("infra_checks_total", 4),
            "threat_feeds_checked": unified.get("threat_feeds_checked", 0),
            "threat_feeds_total": unified.get("threat_feeds_total", 0),
            "threat_feeds_pct": unified.get("threat_feeds_pct", 0),
            "confidence_explanation": unified["confidence_explanation"],
            "classification": classification,
            "risk_band": risk_band,
            "adjustments": adjustments,
            "findings": findings,
            "score_diff": score_diff,
            "sandbox_http_status": (ctx.sandbox or {}).get("http_status"),
            "complete": ctx.enrichment is not None and ctx.sandbox is not None,
        },
    }


def build_final_event(ctx: ScanContext, now: datetime | None = None) -> dict[str, Any]:
    """Build a ``url.verdict.final`` payload (caller validates with ``validate_event``)."""
    outcome = decide(ctx)
    stamp = (now or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z")
    enrichment_data = dict(ctx.enrichment or {})
    enrichment_data["decision"] = outcome["decision"]
    if ctx.vision:
        enrichment_data["vision"] = ctx.vision
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "tenant_id": ctx.tenant_id,
        "url_hash": ctx.url_hash,
        "occurred_at": stamp,
        "trace_id": ctx.trace_id,
        "scan_id": ctx.scan_id,
        "raw_url": ctx.raw_url,
        "normalized_host": ctx.normalized_host,
        "verdict": outcome["verdict"],
        "risk_score": outcome["risk_score"],
        "scan_stage": "FINAL",
        "lexical_features": ctx.lexical_features,
        "enrichment_data": enrichment_data,
        "shap_explanation": ctx.shap_explanation or {},
        "screenshot_s3_key": (ctx.sandbox or {}).get("screenshot_s3_key"),
        "matched_brand": outcome["matched_brand"],
    }


class AggregationStore:
    """In-memory join of slow-path events. Kafka keying keeps one scan on one partition."""

    def __init__(self, max_wait_seconds: float = MAX_WAIT_SECONDS) -> None:
        self._pending: dict[tuple[str, str], ScanContext] = {}
        self._max_wait = max_wait_seconds

    def __len__(self) -> int:
        return len(self._pending)

    def open(self, ctx: ScanContext) -> None:
        self._pending[ctx.key] = ctx

    def get(self, tenant_id: str, scan_id: str) -> ScanContext | None:
        return self._pending.get((tenant_id, scan_id))

    def close(self, tenant_id: str, scan_id: str) -> ScanContext | None:
        return self._pending.pop((tenant_id, scan_id), None)

    def is_ready(self, ctx: ScanContext) -> bool:
        if ctx.enrichment is None or ctx.sandbox is None:
            return False
        if ctx.sandbox.get("screenshot_s3_key") and ctx.vision is None:
            return False
        return True

    def stale(self, now_monotonic: float | None = None) -> list[ScanContext]:
        cutoff = (time.monotonic() if now_monotonic is None else now_monotonic) - self._max_wait
        return [ctx for ctx in self._pending.values() if ctx.created_monotonic <= cutoff]
