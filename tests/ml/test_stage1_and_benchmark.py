"""Phase 1 tests: Stage 1 12-layer detection engine & Stage 11 Competitive Benchmark Lab."""

from __future__ import annotations

import pytest

from guardurl_features import (
    FEATURE_NAMES,
    analyze_url_threat_signals,
    apply_domain_safeguard,
    evaluate_stage1_layers,
    extract,
)
from ml.benchmark.benchmark_lab import CATEGORIES, run_benchmark
from ml.benchmark.competitors import inspect_competitor_readiness


def test_stage1_detects_typosquatting_fake_storefronts_and_scam_campaigns_without_fp() -> None:
    # 1. Standalone 1-edit-distance typosquatting (no login keyword needed)
    typo = analyze_url_threat_signals("https://micrsoft-portal.com/auth")
    assert typo.typosquatting_detected is True
    assert typo.brand_risk_tier == "high"

    typo2 = analyze_url_threat_signals("https://paypl-support.net/resolution")
    assert typo2.typosquatting_detected is True
    score_t2, _, _ = apply_domain_safeguard(
        "https://paypl-support.net/resolution",
        calibrated_prob=0.12,
        allow_threshold=0.025,
        block_threshold=0.65,
    )
    assert score_t2 >= 0.95

    # 2. Fake retail storefront pattern
    store_sig = analyze_url_threat_signals("https://nike-outlet-80off.shop/flashsale/checkout")
    assert store_sig.fake_storefront_cue is True
    score_st, _, _ = apply_domain_safeguard(
        "https://nike-outlet-80off.shop/flashsale/checkout",
        calibrated_prob=0.15,
        allow_threshold=0.025,
        block_threshold=0.65,
    )
    assert score_st >= 0.55

    # 3. Scam campaign pattern (crypto airdrop + shared hosting)
    scam_sig = analyze_url_threat_signals("https://msft-airdrop-claim-reward.netlify.app/")
    assert scam_sig.scam_campaign_cue is True

    # 4. Legitimate retail & official controls MUST NOT false-positive
    for legit_url in (
        "https://www.shopify.com/pricing",
        "https://www.furukawashiko-online.shop/c/category/note/XH20",
        "https://docs.python.org/3/library/urllib.parse.html",
    ):
        lsig = analyze_url_threat_signals(legit_url)
        assert lsig.typosquatting_detected is False
        assert lsig.fake_storefront_cue is False
        assert lsig.scam_campaign_cue is False

    # 5. All 12 Stage 1 modules execute and report clean structured dictionaries
    feats_row = extract(["https://nike-outlet-80off.shop/flashsale/checkout"])[0].tolist()
    feats = dict(zip(FEATURE_NAMES, feats_row, strict=True))
    layers = evaluate_stage1_layers(
        "https://nike-outlet-80off.shop/flashsale/checkout",
        calibrated_prob=score_st,
        signals=store_sig,
        lexical_features=feats,
    )
    assert len(layers) == 12
    by_name = {entry["layer"]: entry for entry in layers}
    assert by_name["fake_storefront_detection"]["status"] == "DETECTED"
    assert by_name["malicious_infrastructure_detection"]["status"] == "NOT_CHECKED"
    assert by_name["website_content_classification"]["status"] == "NOT_CHECKED"


def test_benchmark_lab_runs_zero_leakage_across_all_10_categories() -> None:
    report = run_benchmark(max_per_real_category=40, seed=42, write_outputs=False)
    assert report["leakage_audit"]["domain_overlap_count"] == 0
    assert report["leakage_audit"]["leakage_free"] is True

    for cat in CATEGORIES:
        assert cat in report["per_category"]
        assert report["per_category"][cat]["flag_or_block"]["count"] > 0

    # SSRF attempts and punycode attacks must be 100% caught
    assert report["per_category"]["ssrf_attempts"]["flag_or_block"]["recall"] == 1.0
    assert report["per_category"]["punycode_attacks"]["flag_or_block"]["recall"] == 1.0

    # Held-out real-only metrics stay separate from curated probes
    real_m = report["held_out_real_only"]["flag_or_block"]
    assert real_m["count"] > 0
    assert real_m["recall"] >= 0.90

    # Competitor adapters stay honestly unconfigured without live keys
    readiness = inspect_competitor_readiness()
    assert set(readiness.keys()) == {"virustotal", "urlscan_io", "urlvoid_apivoid"}
