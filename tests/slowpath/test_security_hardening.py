"""Regression & security test suite for Stages 2-9 hardening upgrades."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import PUBLIC_IP, ROOT, make_scan_event

from aw import aggregator, enrichment, ssrf, threat_intel, worker  # type: ignore  # noqa: E402
from sbx import capture as sbx_capture  # type: ignore  # noqa: E402

PUBLIC = lambda host: [PUBLIC_IP]  # noqa: E731


def _ctx(event, **kw):
    ctx = aggregator.ScanContext(
        tenant_id=event["tenant_id"],
        scan_id=event["scan_id"],
        url_hash=event["url_hash"],
        trace_id=event["trace_id"],
        raw_url=event["raw_url"],
        normalized_host=event["normalized_host"],
        fast_verdict=event["verdict"],
        fast_score=event["risk_score"],
        lexical_features=event["lexical_features"],
    )
    for k, v in kw.items():
        setattr(ctx, k, v)
    return ctx


OK_PROBES = {"dns": {"status": "ok"}, "tls": {"status": "ok"}, "whois": {"status": "ok"}}


# ----------------------------------------------------------- Stage 2: Risk Scoring & Domain Age
def test_old_compromised_domain_never_receives_age_discount_and_blocks_on_malicious_intel() -> None:
    """26-year-old established domain with confirmed malware/phishing MUST receive CRITICAL verdict."""
    enr = enrichment.build_enrichment(
        "compromised-1999.example",
        raw_url="https://compromised-1999.example/payload.exe",
        resolver=PUBLIC,
        whois_client=lambda s, q: (
            "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 1999-01-01T00:00:00Z\n"
        ),
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "cert_age_days": 30, "days_remaining": 60, "protocol": "TLSv1.3"},
        threat_intel_providers=[
            threat_intel.UrlhausProvider(
                auth_key="test-key",
                transport=lambda m, u, h, b, t: (200, json.dumps({"query_status": "ok", "threat": "malware_download", "url_status": "online"}).encode()),
            ),
            threat_intel.VirusTotalProvider(
                api_key="vt-key",
                transport=lambda m, u, h, b, t: (200, json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}}).encode()),
            ),
        ],
    )
    assert any(s["id"] == "domain_established" and s["severity"] == "info" for s in enr["signals"])

    out = aggregator.decide(_ctx(make_scan_event(risk_score=0.25), enrichment=enr))
    # Clean VirusTotal MUST NOT cancel URLhaus confirmed malicious, and 26y age MUST give 0 discount!
    assert out["verdict"] == "MALICIOUS"
    assert out["threat_risk_score"] >= 85
    assert out["risk_band"] == "CRITICAL_RISK"
    assert all(a["id"] != "domain_established" for a in out["decision"]["adjustments"])


def test_new_legitimate_domain_not_convicted_without_corroborating_risk() -> None:
    event = make_scan_event(verdict="BENIGN", risk_score=0.05)
    enr = {
        **OK_PROBES,
        "signals": [
            {"id": "domain_very_new", "severity": "high", "source": "rdap_registry"},
            {"id": "tls_valid", "severity": "positive", "source": "tls_handshake"},
        ],
    }
    out = aggregator.decide(_ctx(event, enrichment=enr))
    assert out["verdict"] == "BENIGN"
    assert out["threat_risk_score"] < 40


def test_duplicate_signals_do_not_inflate_score_and_metrics_stay_separated() -> None:
    event = make_scan_event(risk_score=0.16)
    enr = {
        **OK_PROBES,
        "signals": [
            {"id": "tls_valid", "severity": "positive", "source": "tls_handshake", "confidence": 90},
            {"id": "tls_valid", "severity": "positive", "source": "backup_tls", "confidence": 50},
        ],
    }
    ctx = _ctx(event, enrichment=enr)
    ctx.model_calibrated = False
    out = aggregator.decide(ctx)
    assert out["model_probability"] is None  # Part 3.1: never expose uncalibrated score as probability
    assert 0 <= out["threat_risk_score"] <= 100
    assert 0 <= out["detection_confidence"] <= 100
    assert len([f for f in out["findings"] if f["signal_id"] == "tls_valid"]) == 1
    assert out["score_diff"]["initial_score"] == 16
    assert out["score_diff"]["final_score"] < 16
    assert out["score_diff"]["why_changed"]


def test_insufficient_evidence_classification_when_all_probes_unavailable() -> None:
    event = make_scan_event(risk_score=0.35)
    enr = {
        "dns": {"status": "failed"},
        "tls": {"status": "skipped"},
        "whois": {"status": "unavailable"},
        "signals": [],
        "threat_intel": {"providers_checked": [], "providers_unavailable": ["urlhaus (not_configured)"]},
    }
    out = aggregator.decide(_ctx(event, enrichment=enr))
    assert out["verdict"] == "UNKNOWN"
    assert out["classification"] == "INSUFFICIENT_EVIDENCE"


# ----------------------------------------------------------- Stage 4 & 5: Threat Intel & RDAP/Redirects
def test_threat_intel_handles_rate_limit_auth_fail_and_network_error() -> None:
    gsb_rl = threat_intel.GoogleSafeBrowsingProvider(
        api_key="k1",
        transport=lambda m, u, h, b, t: (429, b"rate limited"),
    )
    vt_auth = threat_intel.VirusTotalProvider(
        api_key="k2",
        transport=lambda m, u, h, b, t: (401, b"bad key"),
    )

    def _boom(m, u, h, b, t):
        raise TimeoutError("timed out")

    pt_down = threat_intel.PhishTankProvider(api_key="k3", transport=_boom)
    unconf = threat_intel.UrlhausProvider(auth_key="")

    summary = threat_intel.query_threat_intelligence(
        "https://example.org/check",
        providers=[gsb_rl, vt_auth, pt_down, unconf],
    )
    statuses = {p["provider"]: p["status"] for p in summary["providers"]}
    assert statuses == {
        "google_safe_browsing": "RATE_LIMITED",
        "virustotal": "AUTH_FAILED",
        "phishtank": "UNAVAILABLE",
        "urlhaus": "NOT_CONFIGURED",
    }
    assert summary["confirmed_malicious"] is False
    assert len(summary["providers_unavailable"]) == 4


def test_rdap_privacy_and_redirect_ssrf_detection() -> None:
    rdap_res = enrichment.probe_rdap(
        "new-site.example",
        transport=lambda m, u, h, b, t: (
            200,
            json.dumps(
                {
                    "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Privacy Registry LLC redacted"]]]}],
                }
            ).encode(),
        ),
    )
    assert rdap_res["status"] == "ok"
    assert rdap_res["privacy_protected"] is True

    redir = enrichment.probe_redirects(
        "https://redirect-hop.example/go",
        resolver=lambda h: [PUBLIC_IP] if h == "redirect-hop.example" else ["169.254.169.254"],
        requester=lambda u, ip, to: (302, {"location": "http://169.254.169.254/latest/meta-data/"}),
    )
    assert redir["redirect_to_private"] is True
    assert redir["status"] == "DETECTED"


def test_checks_matrix_never_marks_skipped_checks_as_passed() -> None:
    enr = enrichment.build_enrichment(
        "offline-site.invalid",
        resolver=lambda h: (_ for _ in ()).throw(OSError("nxdomain")),
        whois_client=lambda s, q: (_ for _ in ()).throw(TimeoutError("timeout")),
    )
    checks = enr["checks"]
    assert checks["dns"]["status"] == "FAILED"
    assert checks["tls"]["status"] == "NOT_CHECKED"
    assert checks["domain_registration"]["status"] == "UNAVAILABLE"
    assert checks["threat_intelligence"]["status"] == "UNAVAILABLE"


# ----------------------------------------------------------- Stage 6: SSRF & No --no-sandbox
@pytest.mark.parametrize(
    "obfuscated_host",
    ["2130706433", "0x7f000001", "0177.0.0.1", "metadata.google.internal", "db.default.svc"],
)
def test_ssrf_blocks_encoded_and_metadata_hosts(obfuscated_host: str) -> None:
    with pytest.raises(ssrf.UnsafeTargetError):
        ssrf.assert_public_host(obfuscated_host, resolver=PUBLIC)
    assert sbx_capture.request_allowed(f"http://{obfuscated_host}/secret", resolver=PUBLIC) is False


def test_sandbox_capture_disabled_without_isolation_and_no_no_sandbox_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SANDBOX_ISOLATION_VERIFIED", raising=False)
    assert sbx_capture.capture("https://example.org") == (None, None, None)

    capture_src = (ROOT / "services" / "sandbox-service" / "app" / "capture.py").read_text(encoding="utf-8")
    # Ensure insecure Chrome launch argument is never passed
    assert '"--no-sandbox"' not in capture_src and "'--no-sandbox'" not in capture_src


def test_worker_deduplicates_replayed_scan_requested() -> None:
    from aw import bus

    pub = bus.InMemoryPublisher()
    enr_calls = []

    def enrich(host: str, raw_url: str | None = None):
        enr_calls.append((host, raw_url))
        return {**OK_PROBES, "signals": []}

    w = worker.SlowPathWorker(
        publisher=pub,
        writer=None,
        explain=lambda feats: {"method": "tree_shap", "top_features": []},
        enrich=enrich,
    )
    scan = make_scan_event(risk_score=0.5)
    w.handle("url.scan.requested", scan)
    w.handle("url.sandbox.completed", sbx_capture.build_sandbox_event(scan=scan, screenshot_key=None, dom_key=None, http_status=200))
    # Replay exact same url.scan.requested event after finalization
    w.handle("url.scan.requested", scan)
    assert len(enr_calls) == 1


# ------------------------------------------- Audit Hardening: Unified Verdict, TI & SSRF Coverage
def test_safe_to_visit_requires_all_checks_passed_never_intel_no_match_alone() -> None:
    """Threat Intel returning NO_MATCH alone MUST NOT certify SAFE_TO_VISIT without DNS/TLS/RDAP/Redirect."""
    event = make_scan_event(verdict="BENIGN", risk_score=0.04)

    # Case 1: TI no match, but TLS/Redirects/RDAP not checked -> VERIFICATION_INCOMPLETE
    partial_enr = {
        "dns": {"status": "ok", "address_count": 1},
        "tls": {"status": "skipped", "reason": "not checked"},
        "whois": {"status": "unavailable"},
        "redirects": {"status": "NOT_CHECKED", "hops": [], "cross_domain": False},
        "threat_intel": {
            "providers": [{"provider": "openphish", "status": "NO_MATCH"}],
            "providers_checked": ["openphish"],
            "providers_unavailable": ["virustotal (not_configured)"],
            "confirmed_malicious": False,
            "findings": [],
        },
        "signals": [],
        "checks": {
            "dns": {"status": "PASSED", "detail": "1 public IP"},
            "tls": {"status": "NOT_CHECKED", "detail": "not checked"},
            "domain_registration": {"status": "UNAVAILABLE", "detail": "unavailable"},
            "redirect_chain": {"status": "NOT_CHECKED", "detail": "not checked"},
            "threat_intelligence": {"status": "PASSED", "detail": "Checked: openphish"},
        },
    }
    res_partial = aggregator.decide(_ctx(event, enrichment=partial_enr))
    assert res_partial["unified_verdict"] == "VERIFICATION_INCOMPLETE"
    assert res_partial["verification_coverage"] < 80
    assert res_partial["checks_unavailable"]

    # Case 2: All live verification probes executed cleanly with zero blocking indicators -> SAFE_TO_VISIT
    full_enr = {
        "dns": {"status": "ok", "address_count": 2},
        "tls": {"status": "ok", "verified": True, "issuer": "DigiCert", "days_remaining": 180},
        "whois": {"status": "ok", "created": "2010-05-01", "domain_age_days": 6000},
        "redirects": {"status": "PASSED", "hops": [{"url": "https://example.org", "status": 200}], "hop_count": 0, "cross_domain": False},
        "threat_intel": {
            "providers": [{"provider": "openphish", "status": "NO_MATCH"}],
            "providers_checked": ["openphish", "cert_transparency"],
            "providers_unavailable": ["virustotal (not_configured)"],
            "confirmed_malicious": False,
            "findings": [],
        },
        "signals": [{"id": "tls_valid", "severity": "positive", "source": "tls_handshake"}],
        "checks": {
            "dns": {"status": "PASSED", "detail": "2 public IPs"},
            "tls": {"status": "PASSED", "detail": "DigiCert"},
            "domain_registration": {"status": "PASSED", "detail": "2010-05-01"},
            "redirect_chain": {"status": "PASSED", "detail": "0 redirect hop(s)"},
            "threat_intelligence": {"status": "PASSED", "detail": "Checked: openphish, cert_transparency"},
        },
    }
    res_full = aggregator.decide(_ctx(event, enrichment=full_enr))
    assert res_full["unified_verdict"] == "SAFE_TO_VISIT"
    assert res_full["threat_risk_score"] < 20
    assert res_full["evidence_confidence"] >= 70


@pytest.mark.parametrize(
    "ssrf_host",
    ["127.1", "10.1", "fd00:ec2::254", "::ffff:127.0.0.1", "192.168.0.1", "metadata.goog"],
)
def test_ssrf_blocks_short_form_ipv6_ula_and_never_probes_internal_target(ssrf_host: str) -> None:
    called: list[str] = []
    enr = enrichment.build_enrichment(
        ssrf_host,
        raw_url=f"http://{ssrf_host}/latest/meta-data",
        resolver=PUBLIC,
        whois_client=lambda s, q: called.append("whois") or "",
        tls_probe=lambda h, a: called.append("tls") or {},
        redirect_requester=lambda u, ip, t: called.append("redir") or (200, {}),
        threat_intel_providers=[],
    )
    assert called == []
    assert enr["dns"]["status"] == "blocked"
    out = aggregator.decide(_ctx(make_scan_event(risk_score=0.02), enrichment=enr))
    assert out["unified_verdict"] == "BLOCKED"
    assert out["verdict"] == "MALICIOUS"
    assert out["threat_risk_score"] == 100


def test_conflicting_ti_openphish_hit_overrides_valid_tls_and_clean_ct() -> None:
    enr = enrichment.build_enrichment(
        "phish-valid-tls.example",
        raw_url="https://phish-valid-tls.example/login",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2012-01-01T00:00:00Z\n",
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "cert_age_days": 40, "days_remaining": 50, "protocol": "TLSv1.3"},
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.OpenPhishLocalProvider(
                transport=lambda m, u, h, b, t: (200, b"https://phish-valid-tls.example/login\n"),
            ),
            threat_intel.CertTransparencyProvider(
                transport=lambda m, u, h, b, t: (200, json.dumps([{"id": 1}]).encode()),
            ),
        ],
    )
    assert enr["checks"]["threat_intelligence"]["status"] == "DETECTED"
    out = aggregator.decide(_ctx(make_scan_event(risk_score=0.10), enrichment=enr))
    assert out["unified_verdict"] == "BLOCKED"
    assert out["threat_risk_score"] >= 85


def test_nat64_rfc6052_allows_public_ipv4_and_blocks_private_ipv4() -> None:
    """NAT64 synthesized 64:ff9b::/96 must allow public IPv4 (Cloudflare/Vercel) while blocking 127.0.0.1/169.254.x."""
    assert ssrf.is_public_ip("64:ff9b::6812:212d") is True  # 104.18.33.45 (Cloudflare public)
    assert ssrf.is_public_ip("64:ff9b::7f00:1") is False  # 127.0.0.1 loopback
    assert ssrf.is_public_ip("64:ff9b::a9fe:a9fe") is False  # 169.254.169.254 metadata
    assert ssrf.assert_public_host("openai.example", resolver=lambda h: ["104.18.33.45", "64:ff9b::6812:212d"])
    with pytest.raises(ssrf.UnsafeTargetError):
        ssrf.assert_public_host("rebind-nat64.example", resolver=lambda h: ["104.18.33.45", "64:ff9b::7f00:1"])


def test_deep_reconciliation_clears_legitimate_non_tranco_and_flags_html_phishing() -> None:
    """Legitimate non-Tranco site (.live, >60d old, clean TLS/DNS/redirects/TI) reconciles to SAFE_TO_VISIT."""
    legit_enr = enrichment.build_enrichment(
        "www.epic-sports.live",
        raw_url="https://www.epic-sports.live/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2025-06-01T00:00:00Z\n",
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Google Trust Services", "cert_age_days": 60, "days_remaining": 60, "protocol": "TLSv1.3"},
        redirect_requester=lambda u, ip, t: (200, {"strict-transport-security": "max-age=31536000"}),
        threat_intel_providers=[
            threat_intel.OpenPhishLocalProvider(transport=lambda m, u, h, b, t: (200, b"https://other-phish.invalid/\n")),
            threat_intel.UrlhausPublicFeedProvider(transport=lambda m, u, h, b, t: (200, b"https://other-malware.invalid/bin\n")),
        ],
    )
    evt = make_scan_event(verdict="SUSPICIOUS", risk_score=0.58)
    evt["lexical_features"] = {
        "is_ip_host": 0,
        "is_punycode": 0,
        "has_at_symbol": 0,
        "brand_in_subdomain_or_path": 0,
        "suspicious_keyword_count": 0,
    }
    res_clean = aggregator.decide(_ctx(evt, enrichment=legit_enr))
    assert res_clean["unified_verdict"] == "SAFE_TO_VISIT"
    assert res_clean["threat_risk_score"] < 20
    assert any(a["id"] == "deep_verification_reconciled" for a in res_clean["decision"]["adjustments"])

    # Meanwhile, URLhaus public feed hit MUST immediately block without needing an API key
    mal_enr = enrichment.build_enrichment(
        "clean-host-compromised.live",
        raw_url="https://clean-host-compromised.live/payload.exe",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2020-01-01T00:00:00Z\n",
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "cert_age_days": 50, "days_remaining": 40},
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.UrlhausPublicFeedProvider(
                transport=lambda m, u, h, b, t: (200, b"https://clean-host-compromised.live/payload.exe\n")
            )
        ],
    )
    res_mal = aggregator.decide(_ctx(evt, enrichment=mal_enr))
    assert res_mal["unified_verdict"] == "BLOCKED"
    assert res_mal["threat_risk_score"] >= 85


# ------------------------------------------- Audit Bugfixes: Partial TI, Network Timeouts, Risk Tiers
def test_partial_threat_intel_and_timeout_distinction_from_no_https() -> None:
    """1/6 active TI feeds + TLS/Redirect timeouts -> PARTIAL TI, realistic coverage, NOT no_https."""
    unavail_providers = [
        threat_intel.UrlhausPublicFeedProvider(
            transport=lambda m, u, h, b, t: (_ for _ in ()).throw(TimeoutError("timeout"))
        ),
        threat_intel.CertTransparencyProvider(
            transport=lambda m, u, h, b, t: (_ for _ in ()).throw(TimeoutError("timeout"))
        ),
        threat_intel.PhishTankProvider(api_key=None),
        threat_intel.GoogleSafeBrowsingProvider(api_key=None),
        threat_intel.VirusTotalProvider(api_key=None),
        threat_intel.OpenPhishLocalProvider(
            transport=lambda m, u, h, b, t: (200, b"https://other-phish.invalid/\n")
        ),
    ]
    enr = enrichment.build_enrichment(
        "beeg.porn",
        raw_url="https://beeg.porn/xnxx/tag/example/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2014-01-01T00:00:00Z\n",
        tls_probe=lambda h, a: {"status": "failed", "error_kind": "timeout", "reason": "tls_timeout"},
        redirect_requester=lambda u, ip, t: (_ for _ in ()).throw(TimeoutError("redirect timed out")),
        threat_intel_providers=unavail_providers,
    )
    # Must NOT emit no_https when failure is a network TimeoutError / connection_reset
    sig_ids = {s["id"] for s in enr["signals"]}
    assert "no_https" not in sig_ids
    assert "tls_timeout" in sig_ids
    assert enr["checks"]["threat_intelligence"]["status"] == "PARTIAL"
    assert "1/6 active feeds checked: openphish" in enr["checks"]["threat_intelligence"]["detail"]

    out = aggregator.decide(_ctx(make_scan_event(verdict="ALLOW", risk_score=0.10), enrichment=enr))
    assert out["unified_verdict"] == "VERIFICATION_INCOMPLETE"
    assert out["risk_tier"] == "LOW_RISK"
    assert out["risk_tier_label"] == "Low Risk"
    # Proportional coverage (10 lex + 20 dns + 0 tls_timeout + 15 rdap + 0 redir + 3 TI = 48%)
    assert out["verification_coverage"] <= 55
    assert out["evidence_confidence"] < out["verification_coverage"]


def test_confirmed_connection_refused_tls_still_flags_no_https_as_suspicious() -> None:
    enr = enrichment.build_enrichment(
        "http-only-site.example",
        raw_url="http://http-only-site.example/login",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2020-01-01T00:00:00Z\n",
        tls_probe=lambda h, a: {"status": "failed", "error_kind": "connection_refused", "reason": "no_https"},
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.OpenPhishLocalProvider(transport=lambda m, u, h, b, t: (200, b"https://other.invalid/\n"))
        ],
    )
    assert any(s["id"] == "no_https" for s in enr["signals"])
    out = aggregator.decide(_ctx(make_scan_event(verdict="ALLOW", risk_score=0.10), enrichment=enr))
    assert out["unified_verdict"] == "SUSPICIOUS"


def test_routine_lets_encrypt_renewal_has_no_tls_fresh_penalty_and_coverage_reflects_partial_feeds() -> None:
    providers = [
        threat_intel.OpenPhishLocalProvider(transport=lambda m, u, h, b, t: (200, b"https://phish.invalid/\n")),
        threat_intel.UrlhausPublicFeedProvider(transport=lambda m, u, h, b, t: (_ for _ in ()).throw(TimeoutError("timeout"))),
        threat_intel.CertTransparencyProvider(transport=lambda m, u, h, b, t: (_ for _ in ()).throw(TimeoutError("timeout"))),
        threat_intel.PhishTankProvider(api_key=None),
        threat_intel.GoogleSafeBrowsingProvider(api_key=None),
        threat_intel.VirusTotalProvider(api_key=None),
    ]
    enr = enrichment.build_enrichment(
        "www.keekass.com",
        raw_url="https://www.keekass.com/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2018-02-01T00:00:00Z\n",
        tls_probe=lambda h, a: {
            "status": "ok",
            "verified": True,
            "issuer": "Let's Encrypt",
            "cert_age_days": 6,
            "days_remaining": 84,
            "validity_period_days": 90,
            "protocol": "TLSv1.3",
        },
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=providers,
    )
    sig_ids = {s["id"] for s in enr["signals"]}
    assert "tls_valid" in sig_ids
    assert "tls_fresh" not in sig_ids

    out = aggregator.decide(_ctx(make_scan_event(verdict="ALLOW", risk_score=0.05), enrichment=enr))
    # Must NOT get +8.0 penalty from routine 90-day Let's Encrypt renewal (tls_valid keeps score low: <=5)
    assert out["threat_risk_score"] <= 5
    assert all(adj["id"] != "tls_fresh" for adj in out["decision"]["adjustments"])
    # Honest proportional coverage: 4/4 infra + 1/6 feeds -> ~55% (NOT 83%)
    assert out["infra_checks_completed"] == 4
    assert out["infra_checks_total"] == 4
    assert out["threat_feeds_checked"] == 1
    assert out["threat_feeds_total"] == 6
    assert out["threat_feeds_pct"] == 17
    assert out["verification_coverage"] <= 60
    assert out["unified_verdict"] == "VERIFICATION_INCOMPLETE"


def test_tls_fresh_only_applies_when_corroborated_by_new_domain_or_suspicious_signals() -> None:
    # Uncorroborated injected tls_fresh signal yields 0.0 penalty and routine explanation
    out_routine = aggregator.decide(
        _ctx(
            make_scan_event(verdict="ALLOW", risk_score=0.05),
            enrichment={
                "dns": {"status": "ok"},
                "tls": {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "cert_age_days": 5},
                "whois": {"status": "ok", "domain_age_days": 2000},
                "redirects": {"status": "PASSED", "hops": []},
                "signals": [{"id": "tls_fresh", "severity": "medium", "source": "tls_handshake"}],
            },
        )
    )
    assert out_routine["threat_risk_score"] == 5
    assert all(a["id"] != "tls_fresh" for a in out_routine["decision"]["adjustments"])

    # Corroborated with <30d newly registered domain retains +8.0 penalty with clear explanation
    enr_corr = enrichment.build_enrichment(
        "brand-new-shop.example",
        raw_url="https://brand-new-shop.example/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: " + (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT00:00:00Z") + "\n",
        tls_probe=lambda h, a: {
            "status": "ok",
            "verified": True,
            "issuer": "Let's Encrypt",
            "cert_age_days": 2,
            "days_remaining": 88,
            "validity_period_days": 90,
        },
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.OpenPhishLocalProvider(transport=lambda m, u, h, b, t: (200, b"https://other.invalid/\n"))
        ],
    )
    tls_fresh_sig = next((s for s in enr_corr["signals"] if s["id"] == "tls_fresh"), None)
    assert tls_fresh_sig is not None
    assert "newly registered domain" in tls_fresh_sig["detail"].lower()
    out_corr = aggregator.decide(_ctx(make_scan_event(verdict="ALLOW", risk_score=0.05), enrichment=enr_corr))
    assert any(a["id"] == "tls_fresh" and a["delta"] > 0 for a in out_corr["decision"]["adjustments"])


def test_cert_transparency_certspotter_fallback_and_partial_feed_reconciliation() -> None:
    def ct_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        if "crt.sh" in url:
            return (502, b"Bad Gateway")
        assert "api.certspotter.com" in url
        return (200, json.dumps([{"id": "123", "dns_names": ["keekass.com", "www.keekass.com"]}]).encode())

    providers = [
        threat_intel.OpenPhishLocalProvider(transport=lambda m, u, h, b, t: (200, b"https://phish.invalid/\n")),
        threat_intel.UrlhausPublicFeedProvider(transport=lambda m, u, h, b, t: (410, b"Gone")),
        threat_intel.CertTransparencyProvider(transport=ct_transport),
        threat_intel.PhishTankProvider(api_key=None),
        threat_intel.GoogleSafeBrowsingProvider(api_key=None),
        threat_intel.VirusTotalProvider(api_key=None),
    ]
    enr = enrichment.build_enrichment(
        "www.keekass.com",
        raw_url="https://www.keekass.com/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "refer: whois.fake.test\n" if s == "whois.iana.org" else "Creation Date: 2018-02-01T00:00:00Z\n",
        tls_probe=lambda h, a: {
            "status": "ok",
            "verified": True,
            "issuer": "Let's Encrypt",
            "cert_age_days": 6,
            "days_remaining": 84,
            "validity_period_days": 90,
            "protocol": "TLSv1.3",
        },
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=providers,
    )
    assert enr["threat_intel"]["providers_checked"] == ["openphish", "cert_transparency"]
    evt = make_scan_event(verdict="UNCERTAIN_SLOW_PATH", risk_score=0.58)
    evt["lexical_features"] = {
        "is_ip_host": 0,
        "is_punycode": 0,
        "has_at_symbol": 0,
        "brand_in_subdomain_or_path": 0,
        "suspicious_keyword_count": 0,
    }
    out = aggregator.decide(_ctx(evt, enrichment=enr))
    # Reconciles false lexical prior down from 58 -> 16/100 instead of staying falsely SUSPICIOUS
    assert out["threat_risk_score"] < 20
    assert out["unified_verdict"] == "VERIFICATION_INCOMPLETE"
    assert out["infra_checks_completed"] == 4
    assert out["threat_feeds_checked"] == 2
    assert out["threat_feeds_total"] == 6
    assert out["threat_feeds_pct"] == 33


def test_zero_key_threat_intel_providers_accuracy_and_rate_limit_safety() -> None:
    # 1. Spamhaus DBL: 127.255.255.x resolver limit must become RATE_LIMITED (never malicious), 127.0.1.4 -> CONFIRMED_MALICIOUS
    dbl_limited = threat_intel.SpamhausDblProvider(resolver=lambda q: ["127.255.255.254"])
    assert dbl_limited.query("https://example.org/").status == "RATE_LIMITED"
    dbl_hit = threat_intel.SpamhausDblProvider(resolver=lambda q: ["127.0.1.4"])
    assert dbl_hit.query("https://evil-phish-dbl.example/").status == "CONFIRMED_MALICIOUS"

    # 2. AlienVault OTX: whitelisted established domains (like python.org with 50 pulses) must be CONFIRMED_CLEAN
    otx_clean = threat_intel.AlienVaultOtxProvider(
        transport=lambda m, u, h, b, t: (
            200,
            json.dumps({
                "validation": [{"source": "majestic", "name": "Whitelisted domain"}],
                "pulse_info": {"count": 50, "pulses": [{"name": "research", "tags": ["phishing"]}]},
            }).encode(),
        )
    )
    res_otx = otx_clean.query("https://docs.python.org/")
    assert res_otx.status == "CONFIRMED_CLEAN"

    # 3. PhishStats exact URL match & URLScan non-consensus remain NO_MATCH when clean
    ps_clean = threat_intel.PhishStatsProvider(transport=lambda m, u, h, b, t: (200, b"[]"))
    assert ps_clean.query("https://www.yahoo.com/").status == "NO_MATCH"
    us_clean = threat_intel.UrlScanPublicProvider(
        transport=lambda m, u, h, b, t: (
            200,
            json.dumps({"total": 1, "results": [{"task": {"domain": "keekass.com"}, "verdicts": {"overall": {"malicious": False}}}]}).encode(),
        )
    )
    assert us_clean.query("https://www.keekass.com/").status == "NO_MATCH"


def test_fast_budget_enrichment_returns_under_1s_even_on_hanging_upstream(tmp_path: Path) -> None:
    import time as _time

    def slow_whois(server: str, q: str) -> str:
        _time.sleep(2.5)
        return ""

    t0 = _time.perf_counter()
    enr = enrichment.build_enrichment(
        "slow-rdap-site.example",
        raw_url="https://slow-rdap-site.example/",
        resolver=PUBLIC,
        whois_client=slow_whois,
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "days_remaining": 70},
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.PhishingDatabaseProvider(
                feed_path=tmp_path / "phish.txt",
                transport=lambda m, u, h, b, t: (200, b"evil-phish-db.example\n"),
            )
        ],
        budget_seconds=0.35,
    )
    elapsed = _time.perf_counter() - t0
    assert elapsed < 0.80, f"Fast budget exceeded: {elapsed:.2f}s"
    assert enr["checks"]["tls"]["status"] == "PASSED"
    assert enr["checks"]["redirect_chain"]["status"] == "PASSED"
    assert enr["whois"]["status"] == "unavailable"

    phish_db = threat_intel.PhishingDatabaseProvider(
        feed_path=tmp_path / "phish2.txt",
        transport=lambda m, u, h, b, t: (200, b"evil-phish-db.example\n"),
    )
    assert phish_db.query("https://evil-phish-db.example/login").status == "CONFIRMED_MALICIOUS"
    assert phish_db.query("https://github.com/login").status == "NO_MATCH"


def test_transient_ssl_and_dns_timeouts_never_trigger_medium_penalties(tmp_path: Path) -> None:
    import ssl as _ssl

    kind, reason = enrichment._classify_network_error(_ssl.SSLError("The handshake operation timed out"))
    assert kind == "timeout"
    assert reason == "tls_timeout"

    sigs_dns_timeout = enrichment.derive_signals(
        {
            "dns": {"status": "failed", "error_kind": "TIMEOUT", "reason": "dns resolution timed out"},
            "tls": {"status": "skipped", "reason": "host unresolved"},
            "whois": {"status": "unavailable"},
            "redirects": {"status": "NOT_CHECKED", "hops": [], "cross_domain": False},
        }
    )
    ids = {s.id: s for s in sigs_dns_timeout}
    assert "dns_timeout" in ids
    assert ids["dns_timeout"].severity == "info"
    assert "dns_unresolved" not in ids

    class SlowHangingProvider:
        name = "slow_hang"

        def query(self, url: str) -> threat_intel.ProviderResult:
            import time as _t

            _t.sleep(2.5)
            return threat_intel.ProviderResult(self.name, "NO_MATCH", 50, "done", "2026-01-01T00:00:00Z")

    enr = enrichment.build_enrichment(
        "ti-headroom-test.example",
        raw_url="https://ti-headroom-test.example/",
        resolver=PUBLIC,
        whois_client=lambda s, q: "",
        tls_probe=lambda h, a: {"status": "ok", "verified": True, "issuer": "Let's Encrypt", "days_remaining": 70},
        redirect_requester=lambda u, ip, t: (200, {}),
        threat_intel_providers=[
            threat_intel.PhishingDatabaseProvider(
                feed_path=tmp_path / "phish3.txt",
                transport=lambda m, u, h, b, t: (200, b"evil-phish-db.example\n"),
            ),
            SlowHangingProvider(),
        ],
        budget_seconds=1.1,
    )
    assert "phishing_db" in enr["threat_intel"]["providers_checked"]
    assert "threat_feeds (finishing in background)" not in enr["threat_intel"]["providers_unavailable"]







