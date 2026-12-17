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
