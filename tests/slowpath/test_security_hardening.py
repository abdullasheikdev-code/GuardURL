"""Regression & security test suite for Stages 2-9 hardening upgrades."""

from __future__ import annotations

import json
import sys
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


