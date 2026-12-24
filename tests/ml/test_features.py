"""Unit, edge-case, offline-guarantee, and latency tests for GuardURL lexical features."""

from __future__ import annotations

import socket
import time

import numpy as np
import pytest
from guardurl_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    extract,
    extract_registered_domain,
    load_feature_schema,
)


def test_feature_schema_matches_feature_names() -> None:
    schema = load_feature_schema()
    assert FEATURE_VERSION == schema["feature_version"]
    assert schema["feature_count"] == len(FEATURE_NAMES)
    assert [f["name"] for f in schema["features"]] == list(FEATURE_NAMES)
    assert [f["index"] for f in schema["features"]] == list(range(len(FEATURE_NAMES)))


def test_extract_determinism_shape_and_dataframe() -> None:
    urls = [
        "https://docs.python.org/3/library/urllib.parse.html",
        "http://paypal-login-verify.xyz/signin?user=a@b.com&next=1",
    ]
    mat1 = extract(urls)
    mat2 = extract(urls)
    assert isinstance(mat1, np.ndarray)
    assert mat1.dtype == np.float32
    assert mat1.shape == (2, len(FEATURE_NAMES))
    assert np.array_equal(mat1, mat2)

    df = extract(urls, as_dataframe=True)
    assert list(df.columns) == list(FEATURE_NAMES)
    assert df.shape == (2, len(FEATURE_NAMES))

    empty = extract([])
    assert empty.shape == (0, len(FEATURE_NAMES))


def test_extract_edge_cases_do_not_crash() -> None:
    very_long = "https://sub." + ("a" * 5000) + ".example.com/" + ("b" * 6000) + "?k=v"
    edge_urls: list[object] = [
        "",
        "   ",
        None,
        "https://acme-corp.com",
        "https://münchen-portal.de/login?redirect=https://other.test//a",
        "https://xn--bcher-kva.example/verify",
        "http://[2001:db8::1]:8443/admin//wallet?x=1&y=2",
        "https://broken-port.org:999999/update?token=%2F%3D%20",
        "http://[malformed::ipv6/path?a=1",
        "https://bit.ly/short123",
        very_long,
    ]
    mat = extract(edge_urls)  # type: ignore[arg-type]
    assert mat.shape == (len(edge_urls), len(FEATURE_NAMES))
    assert np.all(np.isfinite(mat))

    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
    # Empty / None inputs -> all zeros
    assert np.all(mat[0] == 0.0)
    assert np.all(mat[2] == 0.0)
    # IDN / punycode checks
    assert mat[4, idx["is_punycode"]] == 1.0
    assert mat[5, idx["is_punycode"]] == 1.0
    # IPv6 literal with explicit port and double slash
    assert mat[6, idx["is_ip_host"]] == 1.0
    assert mat[6, idx["has_explicit_port"]] == 1.0
    assert mat[6, idx["has_double_slash_in_path"]] == 1.0
    assert mat[6, idx["query_param_count"]] == 2.0
    # Hex escape ratio
    assert mat[7, idx["hex_encoding_ratio"]] > 0.0
    # URL shortener flag
    assert mat[9, idx["is_shortener"]] == 1.0
    # Length capped safely
    assert mat[10, idx["url_length"]] <= 4096.0


def test_host_only_ablation_zeros_path_and_query_signals() -> None:
    urls = ["https://benign-host.org/paypal/login/verify//step?account=1&wallet=2"]
    full = extract(urls, host_only=False)
    host_only = extract(urls, host_only=True)
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    assert full[0, idx["path_length"]] > 0
    assert full[0, idx["brand_in_subdomain_or_path"]] >= 1.0
    assert host_only[0, idx["path_length"]] == 0.0
    assert host_only[0, idx["query_length"]] == 0.0
    assert host_only[0, idx["path_depth"]] == 0.0
    assert host_only[0, idx["query_param_count"]] == 0.0
    assert host_only[0, idx["has_double_slash_in_path"]] == 0.0
    assert host_only[0, idx["brand_in_subdomain_or_path"]] == 0.0


def test_no_network_calls_during_extraction(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny_socket(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network call attempted during offline feature extraction")

    monkeypatch.setattr(socket, "socket", _deny_socket)
    samples = [
        "https://portal.university.edu.au/students/login",
        "http://198.51.100.42:8080/update/wallet",
        "https://verify-paypal.account-check.xyz/auth",
    ]
    mat = extract(samples)
    assert mat.shape == (3, len(FEATURE_NAMES))
    assert extract_registered_domain(samples[0]) == "university.edu.au"
    assert extract_registered_domain("http://[2001:db8::2]/a") == "2001:db8::2"


def test_feature_extraction_microbenchmark_under_3ms() -> None:
    sample_pool = [
        "https://docs.python.org/3/library/urllib.parse.html?highlight=urlsplit#top",
        "http://paypal.verify-account-01.xyz/login/update?session=88412&token=%2Fauth",
        "https://meadow-books-11.co.uk/catalog/history/europe?page=3",
        "http://botnet-loader-12.top:8080/gate/arm7.sh?id=77",
    ]
    # Warm up caches/regexes
    for url in sample_pool * 5:
        extract([url])

    single_ms: list[float] = []
    for i in range(400):
        u = sample_pool[i % len(sample_pool)]
        t0 = time.perf_counter()
        extract([u])
        single_ms.append((time.perf_counter() - t0) * 1000.0)

    batch = sample_pool * 250  # 1000 URLs per batch
    batch_per_url_ms: list[float] = []
    for _ in range(15):
        t0 = time.perf_counter()
        extract(batch)
        batch_per_url_ms.append(((time.perf_counter() - t0) * 1000.0) / len(batch))

    single_p50 = float(np.percentile(single_ms, 50))
    single_p99 = float(np.percentile(single_ms, 99))
    batch_p50 = float(np.percentile(batch_per_url_ms, 50))
    batch_p99 = float(np.percentile(batch_per_url_ms, 99))
    print(
        f"[feature-bench] single p50={single_p50:.4f}ms p99={single_p99:.4f}ms | "
        f"batch(1000)/url p50={batch_p50:.5f}ms p99={batch_p99:.5f}ms"
    )
    assert single_p99 < 3.0


def test_component_brand_weighting_and_trusted_root_allowlist() -> None:
    from guardurl_features import (
        analyze_url_threat_signals,
        apply_domain_safeguard,
        parse_url_components,
    )

    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    # 1. Legitimate search query containing brand names in ?query must NOT trigger brand/keyword hits
    google_search = "https://www.google.com/search?q=paypal+login+verify"
    comp_gs = parse_url_components(google_search)
    assert comp_gs.registered_domain == "google.com"
    assert comp_gs.subdomain == "www"
    assert comp_gs.path == "/search"
    assert comp_gs.query_parameters["q"] == ("paypal login verify",)

    sig_gs = analyze_url_threat_signals(google_search)
    assert sig_gs.is_trusted_root is True
    assert sig_gs.trusted_root_https is True
    assert sig_gs.brand_risk_tier == "low"
    vec_gs = extract([google_search])[0]
    assert vec_gs[idx["brand_in_subdomain_or_path"]] == 0.0
    assert vec_gs[idx["suspicious_keyword_count"]] == 0.0

    # 2. Legitimate search subdomain (r.search.yahoo.com) is trusted; lookalike yahoo-login.com is NOT
    sig_yahoo_sub = analyze_url_threat_signals("https://r.search.yahoo.com/search?p=amazon")
    assert sig_yahoo_sub.is_trusted_root is True
    assert sig_yahoo_sub.trusted_root_https is True

    sig_lookalike = analyze_url_threat_signals("https://yahoo-security-check.com/login")
    assert sig_lookalike.is_trusted_root is False
    assert sig_lookalike.domain_brand_impersonation_hits >= 1
    assert sig_lookalike.brand_risk_tier == "high"

    # 3. High-risk phishing patterns
    sig_amz = analyze_url_threat_signals("https://amazon-login-verify.com")
    assert sig_amz.domain_brand_impersonation_hits >= 1
    assert sig_amz.brand_risk_tier == "high"
    adj_amz, _, _ = apply_domain_safeguard(
        "https://amazon-login-verify.com",
        calibrated_prob=0.40,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert adj_amz >= 0.947086

    # 4. Safeguard caps false positives on verified HTTPS root domains
    adj_yahoo, _, note = apply_domain_safeguard(
        "https://yahoo.com",
        calibrated_prob=0.99,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert adj_yahoo < 0.021196
    assert note is not None

    # 5. Official Microsoft auth portal & shared-hosting separation + punycode homograph escalation
    ms_sig = analyze_url_threat_signals("https://login.microsoftonline.com/")
    assert ms_sig.is_trusted_root is True
    assert ms_sig.trusted_root_https is True

    paas_phish = analyze_url_threat_signals("https://paypal-verify.vercel.app/login")
    assert paas_phish.is_trusted_root is False
    assert paas_phish.brand_risk_tier == "high"

    idn_adj, idn_sig, _ = apply_domain_safeguard(
        "https://xn--pypal-4ve.com/login",
        calibrated_prob=0.88,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert idn_sig.is_punycode is True
    assert idn_adj >= 0.947086

    # 6. Ambiguous abused-TLD without impersonation/keywords/port routes to slow-path review (< block)
    epic_adj, epic_sig, epic_note = apply_domain_safeguard(
        "https://www.epic-sports.live/",
        calibrated_prob=0.977,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert epic_sig.brand_risk_tier == "none"
    assert 0.30 <= epic_adj < 0.70
    assert epic_note is not None and ".live" in epic_note

    # Explicit high-risk port on abused TLD remains BLOCK
    port_adj, _, _ = apply_domain_safeguard(
        "http://botnet-loader-12.top:8080/gate/arm7.sh",
        calibrated_prob=0.99,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert port_adj >= 0.947086


def test_non_allowlisted_adult_or_tranco_domain_never_gets_trusted_platform_label() -> None:
    from guardurl_features import (
        analyze_url_threat_signals,
        apply_domain_safeguard,
        classify_risk_tier,
        evaluate_stage1_layers,
        normalize_unified_verdict,
    )

    test_url = "https://beeg.porn/xnxx/tag/teen-bid-dick-shemale/"
    sig = analyze_url_threat_signals(test_url)
    assert sig.is_trusted_root is False
    assert sig.trusted_root_https is False

    _, adj_sig, note = apply_domain_safeguard(
        test_url,
        calibrated_prob=0.10,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert adj_sig.is_trusted_root is False
    assert adj_sig.trusted_root_https is False
    assert not note or "reputable" not in note.lower()

    layers = evaluate_stage1_layers(test_url, calibrated_prob=0.10, signals=sig)
    rep_layer = next(item for item in layers if item["layer"] == "domain_reputation_analysis")
    assert rep_layer["status"] != "PASSED"
    assert "trusted" not in rep_layer["detail"].lower()

    tier10 = classify_risk_tier(10)
    assert tier10 == {"risk_tier": "LOW_RISK", "risk_tier_label": "Low Risk"}
    verdict10 = normalize_unified_verdict(stage="FAST_PATH", threat_risk_score=10, calibrated_prob=0.10)
    assert verdict10["risk_tier"] == "LOW_RISK"
    assert verdict10["risk_tier_label"] == "Low Risk"


def test_clean_unlisted_and_tranco_https_sites_never_false_block_on_fast_path() -> None:
    from guardurl_features import apply_domain_safeguard, normalize_unified_verdict

    for url, raw_score in (
        ("https://news.ycombinator.com/", 0.908),
        ("https://arxiv.org/abs/2301.00001", 0.672),
        ("https://www.coursera.org/", 0.976),
        ("https://www.keekass.com/", 0.969),
    ):
        adj, sig, _ = apply_domain_safeguard(
            url,
            calibrated_prob=raw_score,
            allow_threshold=0.021196,
            block_threshold=0.947086,
        )
        assert adj < 0.40, (url, adj)
        unified = normalize_unified_verdict(
            stage="FAST_PATH",
            threat_risk_score=int(round(adj * 100)),
            calibrated_prob=adj,
            allow_threshold=0.021196,
            block_threshold=0.947086,
            brand_risk_tier=sig.brand_risk_tier,
            trusted_root_https=sig.trusted_root_https,
        )
        assert unified["unified_verdict"] == "VERIFICATION_INCOMPLETE", (url, unified)



