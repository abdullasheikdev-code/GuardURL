"""Phase 1 regression tests: hard-benign zero-FP protection, unified verdict thresholds, calibration audit."""

from __future__ import annotations

from guardurl_features import normalize_unified_verdict
from ml.benchmark.benchmark_lab import run_benchmark
from ml.benchmark.calibration_audit import run_validation_calibration_audit


def test_fast_path_low_prob_triggers_verification_incomplete_not_false_suspicious() -> None:
    """Probabilities above slow-path dispatch (0.021) but < 0.40 must NOT raise false SUSPICIOUS warnings."""
    low_uncertain = normalize_unified_verdict(
        stage="FAST_PATH",
        threat_risk_score=12,
        calibrated_prob=0.12,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert low_uncertain["unified_verdict"] == "VERIFICATION_INCOMPLETE"

    suspicious = normalize_unified_verdict(
        stage="FAST_PATH",
        threat_risk_score=48,
        calibrated_prob=0.48,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert suspicious["unified_verdict"] == "SUSPICIOUS"

    blocked = normalize_unified_verdict(
        stage="FAST_PATH",
        threat_risk_score=96,
        calibrated_prob=0.96,
        allow_threshold=0.021196,
        block_threshold=0.947086,
    )
    assert blocked["unified_verdict"] == "BLOCKED"


def test_hard_benign_real_world_corpus_has_zero_false_positives() -> None:
    report = run_benchmark(max_per_real_category=40, seed=42, write_outputs=False)
    hb = report["hard_benign_regression"]
    assert hb["count"] >= 10
    assert hb["false_positives"] == 0, f"Unexpected hard-benign FPs: {[c for c in hb['cases'] if c['false_positive']]}"
    user_m = report["held_out_real_only"]["user_suspicious_or_block"]
    assert user_m["precision"] >= 0.94
    assert user_m["false_positive_rate"] <= 0.10


def test_validation_calibration_audit_stays_well_calibrated() -> None:
    audit = run_validation_calibration_audit()
    assert audit["split"] == "val.parquet"
    assert audit["rows"] > 1000
    assert audit["brier_calibrated"] <= 0.05
    assert audit["ece_calibrated"] <= 0.05
    assert audit["roc_auc"] >= 0.98
