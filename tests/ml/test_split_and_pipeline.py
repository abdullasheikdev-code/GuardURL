"""Split zero-leakage, determinism, and ONNX parity tests on the committed CI fixture."""

from __future__ import annotations

from pathlib import Path

import json
import joblib
import numpy as np
import pandas as pd
from guardurl_features import extract

from ml.data.clean import clean_records
from ml.data.split import split_dataset
from ml.export.export_onnx import (
    apply_calibration,
    run_export,
    verify_calibrated_onnx_parity,
    verify_onnx_parity,
)
from ml.training.train_fast import run_training

FIXTURE_CSV = Path(__file__).resolve().parent / "fixtures" / "sample_urls.csv"


def _load_clean_fixture() -> pd.DataFrame:
    df = pd.read_csv(FIXTURE_CSV)
    cleaned, _stats = clean_records(df.to_dict(orient="records"))
    return cleaned


def test_registered_domain_split_has_zero_leakage_and_temporal_holdout() -> None:
    cleaned = _load_clean_fixture()
    assert not cleaned.empty
    train_df, val_df, test_df = split_dataset(cleaned, seed=42, val_frac=0.15, test_frac=0.20)

    assert len(train_df) > 0 and len(val_df) > 0 and len(test_df) > 0
    for split_df in (train_df, val_df, test_df):
        assert set(split_df["label"].unique()) == {0, 1}

    tr_dom = set(train_df["registered_domain"])
    va_dom = set(val_df["registered_domain"])
    te_dom = set(test_df["registered_domain"])
    assert tr_dom.isdisjoint(va_dom)
    assert tr_dom.isdisjoint(te_dom)
    assert va_dom.isdisjoint(te_dom)

    # Most recent timestamped records must be placed in the test split
    timed = cleaned.dropna(subset=["first_seen"]).copy()
    timed["first_seen"] = pd.to_datetime(timed["first_seen"], utc=True)
    max_ts = timed["first_seen"].max()
    latest_domains = set(timed.loc[timed["first_seen"] == max_ts, "registered_domain"])
    assert latest_domains.issubset(te_dom)


def test_training_determinism_and_onnx_parity(tmp_path: Path) -> None:
    cleaned = _load_clean_fixture()
    train_df, val_df, test_df = split_dataset(cleaned, seed=42, val_frac=0.15, test_frac=0.20)

    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    train_df.to_parquet(data_dir / "train.parquet", index=False)
    val_df.to_parquet(data_dir / "val.parquet", index=False)
    test_df.to_parquet(data_dir / "test.parquet", index=False)

    run1_dir = tmp_path / "models1"
    run2_dir = tmp_path / "models2"

    r1 = run_training(
        data_dir=data_dir,
        output_dir=run1_dir,
        seed=42,
        n_trials=3,
        timeout_sec=30,
        enable_mlflow=False,
    )
    r2 = run_training(
        data_dir=data_dir,
        output_dir=run2_dir,
        seed=42,
        n_trials=3,
        timeout_sec=30,
        enable_mlflow=False,
    )

    m1 = r1["metrics"]["lightgbm_calibrated"]["unweighted"]
    m2 = r2["metrics"]["lightgbm_calibrated"]["unweighted"]
    assert m1["pr_auc"] == m2["pr_auc"]
    assert m1["roc_auc"] == m2["roc_auc"]
    assert r1["thresholds"] == r2["thresholds"]
    assert "no_tld_category_ablation" in r1["metrics"]
    assert "hard_benign_view" in r1
    assert "domain_bootstrap_95ci" in r1
    assert "threshold_audit" in r1
    assert "fp_concentration" in r1
    assert r1["thresholds"]["uncertain_band_source"] == "recommended"
    assert len(r1["thresholds"]["active_uncertain_band"]) == 2

    m1_model = joblib.load(run1_dir / "lightgbm_fast.joblib")
    m2_model = joblib.load(run2_dir / "lightgbm_fast.joblib")
    x_test = np.asarray(extract(test_df["url"].tolist()), dtype=np.float32)
    assert np.allclose(m1_model.predict_proba(x_test), m2_model.predict_proba(x_test), atol=1e-12)

    export_dir = tmp_path / "export"
    summary = run_export(
        data_dir=data_dir,
        models_dir=run1_dir,
        export_dir=export_dir,
        min_parity_rows=10000,
        enable_mlflow=False,
    )
    assert summary["parity_rows"] >= 10000
    assert summary["max_prob_diff"] < 1e-5
    assert summary["max_calibrated_prob_diff"] < 1e-5
    assert (export_dir / "model.onnx").exists()
    assert (export_dir / "feature_schema.json").exists()
    assert (export_dir / "thresholds.json").exists()
    assert (export_dir / "model_card.md").exists()

    repeats = (10000 // len(x_test)) + 1
    x_10k = np.tile(x_test, (repeats, 1))[:10000]
    max_diff = verify_onnx_parity(m1_model, export_dir / "model.onnx", x_10k, atol=1e-5)
    assert max_diff < 1e-5

    calibrator = joblib.load(run1_dir / "calibrator.joblib")
    loaded_thresholds = json.loads((export_dir / "thresholds.json").read_text(encoding="utf-8"))
    max_cal_diff = verify_calibrated_onnx_parity(
        m1_model,
        calibrator,
        export_dir / "model.onnx",
        loaded_thresholds,
        x_10k,
        atol=1e-5,
    )
    assert max_cal_diff < 1e-5
    # Verify apply_calibration works standalone on edge/arbitrary raw probs using thresholds.json
    cal_out = apply_calibration(np.array([0.0, 0.5, 1.0]), loaded_thresholds["calibration"])
    assert cal_out.shape == (3,)
    assert np.all((cal_out >= 0.0) & (cal_out <= 1.0))


def test_apply_calibration_matches_both_platt_and_isotonic_calibrators() -> None:
    from ml.models.metrics import ProbabilityCalibrator

    rng = np.random.default_rng(7)
    p_val = rng.uniform(0.01, 0.99, size=400)
    y_val = (rng.uniform(0.0, 1.0, size=400) < p_val).astype(np.int64)
    p_probe = np.linspace(0.001, 0.999, 100)

    for method in ("platt", "isotonic"):
        cal = ProbabilityCalibrator(method).fit(p_val, y_val)
        native = cal.predict(p_probe)
        replayed = apply_calibration(p_probe, cal.to_metadata())
        assert np.max(np.abs(native - replayed)) < 1e-12
