"""Stage 1 modular 12-layer threat detection engine for GuardURL.

Evaluates deterministic security signals across all 12 detection domains alongside
calibrated LightGBM ONNX scores and optional slow-path/threat-intel enrichment,
preserving strict verification boundaries (never marks unexecuted checks PASSED).
"""

from __future__ import annotations

from typing import Any

from guardurl_features.url_intel import (
    UrlThreatSignals,
    _load_intel_config,
    analyze_url_threat_signals,
    is_trusted_root_domain,
)


def evaluate_stage1_layers(
    raw_url: str,
    *,
    calibrated_prob: float | None = None,
    signals: UrlThreatSignals | None = None,
    lexical_features: dict[str, Any] | None = None,
    enrichment: dict[str, Any] | None = None,
    redirect_unwrapped: bool = False,
    wrapper_host: str | None = None,
    is_prohibited_internal: bool = False,
) -> list[dict[str, Any]]:
    """Return structured, evidence-grounded status entries across all 12 Stage 1 modules."""
    sig = signals or analyze_url_threat_signals(raw_url)
    comp = sig.components
    cfg = _load_intel_config()
    lex = lexical_features or {}
    enr = enrichment or {}

    top_tld = comp.suffix.split(".")[-1] if comp.suffix else ""
    is_abused_tld = top_tld in cfg["abused_tlds"]
    official_root = is_trusted_root_domain(comp.registered_domain, comp.sld, comp.suffix, comp.host)

    dns = enr.get("dns") or {}
    tls = enr.get("tls") or {}
    whois = enr.get("whois") or {}
    redir = enr.get("redirects") or {}
    intel = enr.get("threat_intel") or {}
    http_sec = redir.get("http_security") or {}

    sub_depth = int(round(float(lex.get("subdomain_depth", 0))))
    host_entropy = float(lex.get("host_entropy", 0.0))
    hex_ratio = float(lex.get("hex_encoding_ratio", 0.0))

    layers: list[dict[str, Any]] = []

    # 1. URL phishing classification
    prob_val = float(calibrated_prob) if calibrated_prob is not None else None
    layers.append(
        {
            "layer": "url_phishing_classification",
            "status": (
                "NOT_CHECKED"
                if prob_val is None
                else ("DETECTED" if prob_val >= 0.65 else ("WARNING" if prob_val >= 0.025 else "PASSED"))
            ),
            "detail": (
                f"Calibrated fast-path ML score {prob_val:.4f}"
                if prob_val is not None
                else "ML model score unavailable"
            ),
        }
    )

    # 2. Domain reputation analysis
    age_days = whois.get("domain_age_days")
    if is_prohibited_internal or dns.get("status") == "blocked":
        rep_status, rep_detail = "DETECTED", "Prohibited internal/private target"
    elif sig.trusted_root_https:
        rep_status = "PASSED"
        rep_detail = (
            f"Official trusted platform ({comp.registered_domain})"
            if official_root
            else f"Reputable HTTPS root domain ({comp.registered_domain})"
        )
    elif isinstance(age_days, int):
        rep_status = "WARNING" if age_days < 30 else "PASSED"
        rep_detail = f"RDAP/WHOIS age: {age_days} days ({comp.registered_domain})"
    elif intel.get("confirmed_malicious"):
        rep_status, rep_detail = "DETECTED", "Confirmed malicious in active threat feeds"
    else:
        rep_status = "WARNING" if is_abused_tld else "UNAVAILABLE"
        rep_detail = (
            f"Unverified host on elevated-abuse TLD (.{top_tld})"
            if is_abused_tld
            else "Domain outside Top-50K allowlist; live RDAP unverified"
        )
    layers.append({"layer": "domain_reputation_analysis", "status": rep_status, "detail": rep_detail})

    # 3. Brand impersonation detection
    brand_spoof = bool(
        sig.domain_brand_impersonation_hits > 0
        or sig.subdomain_brand_hits > 0
        or http_sec.get("title_brand_mismatch")
    )
    layers.append(
        {
            "layer": "brand_impersonation_detection",
            "status": "DETECTED" if brand_spoof else ("WARNING" if sig.path_brand_hits > 0 else "PASSED"),
            "detail": (
                f"Matched impersonation brand cues: {', '.join(sig.matched_brands_high)}"
                if sig.matched_brands_high
                else (
                    f"Page title spoofs {http_sec['title_brand_mismatch']}"
                    if http_sec.get("title_brand_mismatch")
                    else (
                        f"Non-official path reference: {', '.join(sig.matched_brands_path)}"
                        if sig.matched_brands_path
                        else "No deceptive brand impersonation detected"
                    )
                )
            ),
        }
    )

    # 4. Typosquatting detection
    layers.append(
        {
            "layer": "typosquatting_detection",
            "status": "DETECTED" if sig.typosquatting_detected else "PASSED",
            "detail": (
                f"1-edit/leet lookalike of protected brand on '{comp.sld}'"
                if sig.typosquatting_detected
                else "No typosquatting edit-distance brand match"
            ),
        }
    )

    # 5. Homoglyph attack detection
    layers.append(
        {
            "layer": "homoglyph_attack_detection",
            "status": "DETECTED" if (sig.is_punycode and not sig.is_trusted_root) else "PASSED",
            "detail": (
                f"Internationalized IDN/Punycode host detected ({comp.host})"
                if sig.is_punycode
                else "Standard ASCII hostname (no IDN homoglyphs)"
            ),
        }
    )

    # 6. Suspicious redirect detection
    if redir.get("redirect_to_private"):
        red_st, red_dt = "DETECTED", "Live redirect targeted prohibited private/internal network"
    elif redir.get("status") in {"WARNING", "DETECTED"} or sig.open_redirect_untrusted:
        red_st = "WARNING"
        red_dt = (
            "Open-redirect parameter points to unverified external host"
            if sig.open_redirect_untrusted
            else f"Multi-hop/cross-domain HTTP redirect ({redir.get('hop_count', 0)} hops)"
        )
    elif redirect_unwrapped and wrapper_host:
        red_st, red_dt = "PASSED", f"Search/tracking wrapper ({wrapper_host}) safely unwrapped to {comp.host}"
    elif redir.get("status") == "PASSED":
        red_st, red_dt = "PASSED", f"Clean live redirect check ({redir.get('hop_count', 0)} hops)"
    else:
        red_st = "PASSED" if not sig.open_redirect_untrusted else "WARNING"
        red_dt = "No untrusted open-redirect parameter detected"
    layers.append({"layer": "suspicious_redirect_detection", "status": red_st, "detail": red_dt})

    # 7. Credential harvesting detection
    cred_html = bool(http_sec.get("has_password_input") and (sig.brand_risk_tier in {"high", "medium"} or http_sec.get("external_form_host") or http_sec.get("title_brand_mismatch")))
    if cred_html or (sig.suspicious_host_path_hits > 0 and (sig.subdomain_brand_hits > 0 or sig.domain_brand_impersonation_hits > 0 or sig.path_brand_hits > 0)):
        cred_st, cred_dt = "DETECTED", "Credential-harvesting cues combined with untrusted brand/domain context"
    elif sig.suspicious_host_path_hits > 0 or sig.has_at_symbol:
        cred_st, cred_dt = "WARNING", f"Observed {sig.suspicious_host_path_hits} account/login bait term(s)"
    else:
        cred_st, cred_dt = "PASSED", "No credential-harvesting URL or HTML form bait cues detected"
    layers.append({"layer": "credential_harvesting_detection", "status": cred_st, "detail": cred_dt})

    # 8. Fake storefront detection
    layers.append(
        {
            "layer": "fake_storefront_detection",
            "status": "DETECTED" if sig.fake_storefront_cue else "PASSED",
            "detail": (
                f"Storefront discount/outlet lure targeting {', '.join(sig.matched_retail_brands) or comp.registered_domain}"
                if sig.fake_storefront_cue
                else "No fraudulent retail storefront pattern detected"
            ),
        }
    )

    # 9. Malicious infrastructure detection
    if not enr:
        infra_st, infra_dt = "NOT_CHECKED", "Fast Path only; DNS/TLS infrastructure requires Deep Verification"
    elif dns.get("status") == "blocked":
        infra_st, infra_dt = "DETECTED", "SSRF guard blocked non-public/internal IP resolution"
    elif dns.get("status") == "failed" or tls.get("status") == "failed" or (tls.get("status") == "ok" and tls.get("verified") is False):
        infra_st, infra_dt = "WARNING", "DNS resolution or HTTPS TLS verification failed"
    elif dns.get("status") == "ok" and tls.get("verified"):
        infra_st, infra_dt = "PASSED", f"Public DNS ({dns.get('address_count', 1)} IP) and valid CA TLS"
    else:
        infra_st, infra_dt = "UNAVAILABLE", "Incomplete infrastructure probe coverage"
    layers.append({"layer": "malicious_infrastructure_detection", "status": infra_st, "detail": infra_dt})

    # 10. Website content classification
    if not enr or not http_sec:
        cont_st, cont_dt = "NOT_CHECKED", "Passive HTTP/HTML inspection requires Deep Verification"
    elif http_sec.get("title_brand_mismatch") or http_sec.get("external_form_host"):
        cont_st, cont_dt = "DETECTED", f"Page title/form mismatch detected ({http_sec.get('page_title') or 'HTML'})"
    else:
        cont_st, cont_dt = "PASSED", f"HTTP {http_sec.get('final_status', 200)} passive content inspection clean"
    layers.append({"layer": "website_content_classification", "status": cont_st, "detail": cont_dt})

    # 11. Suspicious domain pattern detection
    anom_flags = [
        lbl
        for cond, lbl in (
            (comp.is_ip, "raw IP host"),
            (comp.has_port, "non-standard port"),
            (sig.has_at_symbol, "embedded @ credential syntax"),
            (sub_depth >= 3, "deep subdomain nesting"),
            (host_entropy >= 4.0, "high domain entropy"),
            (hex_ratio > 0.05 and not sig.trusted_root_https, "heavy hex encoding"),
        )
        if cond
    ]
    layers.append(
        {
            "layer": "suspicious_domain_pattern_detection",
            "status": "DETECTED" if (comp.is_ip or sig.has_at_symbol) else ("WARNING" if anom_flags else "PASSED"),
            "detail": f"Structural anomalies: {', '.join(anom_flags)}" if anom_flags else "Normal domain and URL structure",
        }
    )

    # 12. Scam campaign pattern recognition
    layers.append(
        {
            "layer": "scam_campaign_recognition",
            "status": "DETECTED" if sig.scam_campaign_cue else "PASSED",
            "detail": (
                "Matches giveaway/crypto-airdrop/reward-claim scam lure pattern"
                if sig.scam_campaign_cue
                else "No scam campaign lure pattern detected"
            ),
        }
    )

    return layers
