"""Phase 7 statistical data & prediction drift monitor (PSI, KS 2-sample, Wasserstein).

Measures distribution shift between the Phase 2 validation reference baseline and either:
- the held-out temporal test set (baseline shift audit), or
- live production URL batches supplied as a JSON/Parquet sample.

Logs structured drift telemetry to MLflow (``guardurl-drift-monitoring``) and saves a
compact summary artifact cleanly.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import mlflow
import numpy as np
import pandas as pd
from guardurl_features import FEATURE_NAMES, extract
from scipy.stats import ks_2samp, wasserstein_distance

from ml.models.char_cnn import runtime_capabilities

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "ml" / "data" / "processed"
MODELS_DIR = ROOT_DIR / "ml" / "models"
EXPORT_DIR = ROOT_DIR / "ml" / "export"
MONITORING_DIR = Path(__file__).resolve().parent
REPORT_PATH = MONITORING_DIR / "latest_drift_report.json"

PSI_MONITOR_THRESHOLD = 0.10
PSI_ALERT_THRESHOLD = 0.25


def compute_psi(expected: np.ndarray, actual: np.ndarray, *, bins: int = 10) -> float:
    """Population Stability Index using quantile bin edges from the reference distribution."""
    exp = np.asarray(expected, dtype=np.float64)
    act = np.asarray(actual, dtype=np.float64)
    if len(exp) == 0 or len(act) == 0:
        return 0.0

    quantiles = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(exp, quantiles))
    if len(edges) < 3:
        # Low-cardinality binary/discrete feature fallback: unique category proportions
        cats = np.unique(np.concatenate([exp, act]))
        eps = 1e-6
        psi = 0.0
        for c in cats:
            p = max(float(np.mean(exp == c)), eps)
            q = max(float(np.mean(act == c)), eps)
            psi += (q - p) * np.log(q / p)
        return round(float(psi), 6)

    edges[0] = -np.inf
    edges[-1] = np.inf
    exp_counts, _ = np.histogram(exp, bins=edges)
    act_counts, _ = np.histogram(act, bins=edges)

    eps = 1e-6
    exp_pct = np.maximum(exp_counts / max(len(exp), 1), eps)
    act_pct = np.maximum(act_counts / max(len(act), 1), eps)
    psi_val = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    return round(psi_val, 6)


def _drift_status(psi_val: float, ks_p: float) -> str:
    if psi_val >= PSI_ALERT_THRESHOLD:
        return "DRIFT_ALERT"
    if psi_val >= PSI_MONITOR_THRESHOLD or (ks_p < 0.001 and psi_val >= 0.05):
        return "MONITOR"
    return "STABLE"


def _score_calibrated(x_matrix: np.ndarray) -> np.ndarray:
    lgbm_path = MODELS_DIR / "lightgbm_fast.joblib"
    cal_path = MODELS_DIR / "calibrator.joblib"
    if not lgbm_path.exists() or not cal_path.exists():
        raise FileNotFoundError("Phase 2 model artifacts not found in ml/models/")
    lgbm_model = joblib.load(lgbm_path)
    calibrator = joblib.load(cal_path)
    raw_probs = np.asarray(lgbm_model.predict_proba(x_matrix)[:, 1], dtype=np.float64)
    return np.asarray(calibrator.predict(raw_probs), dtype=np.float64)


def run_drift_analysis(
    *,
    current_urls: list[str] | None = None,
    max_ref_rows: int = 5000,
    max_cur_rows: int = 5000,
    log_mlflow: bool = True,
) -> dict[str, Any]:
    """Compute feature & prediction score drift comparing val.parquet vs test/live batch."""
    val_path = PROCESSED_DIR / "val.parquet"
    test_path = PROCESSED_DIR / "test.parquet"
    if not val_path.exists():
        raise FileNotFoundError(f"Reference validation split missing at {val_path}")

    val_df = pd.read_parquet(val_path)
    if len(val_df) > max_ref_rows:
        val_df = val_df.sample(n=max_ref_rows, random_state=42)

    ref_urls = val_df["url"].astype(str).tolist()
    x_ref = np.asarray(extract(ref_urls), dtype=np.float32)
    scores_ref = _score_calibrated(x_ref)

    if current_urls is not None and len(current_urls) >= 5:
        cur_urls = [str(u) for u in current_urls[:max_cur_rows]]
        comparison_label = f"live_traffic_sample ({len(cur_urls)} URLs)"
    else:
        if not test_path.exists():
            raise FileNotFoundError(f"Held-out test split missing at {test_path}")
        test_df = pd.read_parquet(test_path)
        if len(test_df) > max_cur_rows:
            test_df = test_df.sample(n=max_cur_rows, random_state=42)
        cur_urls = test_df["url"].astype(str).tolist()
        comparison_label = f"heldout_temporal_test_split ({len(cur_urls)} URLs)"

    x_cur = np.asarray(extract(cur_urls), dtype=np.float32)
    scores_cur = _score_calibrated(x_cur)

    # Prediction score drift
    score_psi = compute_psi(scores_ref, scores_cur, bins=10)
    score_ks = ks_2samp(scores_ref, scores_cur)
    score_wd = float(wasserstein_distance(scores_ref, scores_cur))

    feature_reports: list[dict[str, Any]] = []
    drift_alert_count = 0
    monitor_count = 0

    for idx, feat_name in enumerate(FEATURE_NAMES):
        ref_col = x_ref[:, idx].astype(np.float64)
        cur_col = x_cur[:, idx].astype(np.float64)
        psi_val = compute_psi(ref_col, cur_col, bins=10)
        ks_res = ks_2samp(ref_col, cur_col)
        ks_stat = round(float(ks_res.statistic), 6)
        ks_p = float(ks_res.pvalue)
        status = _drift_status(psi_val, ks_p)
        if status == "DRIFT_ALERT":
            drift_alert_count += 1
        elif status == "MONITOR":
            monitor_count += 1
        feature_reports.append(
            {
                "feature": feat_name,
                "psi": psi_val,
                "ks_statistic": ks_stat,
                "ks_pvalue": round(ks_p, 6),
                "ref_mean": round(float(np.mean(ref_col)), 4),
                "cur_mean": round(float(np.mean(cur_col)), 4),
                "status": status,
            }
        )

    feature_reports.sort(key=lambda r: r["psi"], reverse=True)
    overall_status = (
        "RETRAIN_RECOMMENDED"
        if drift_alert_count >= 2 or score_psi >= PSI_ALERT_THRESHOLD
        else ("MONITOR" if drift_alert_count == 1 or monitor_count >= 3 else "HEALTHY")
    )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "engine": "scipy_ks_psi_v1",
        "capabilities": runtime_capabilities(),
        "reference_label": f"val.parquet ({len(ref_urls)} URLs)",
        "comparison_label": comparison_label,
        "overall_status": overall_status,
        "summary": {
            "total_features_monitored": len(FEATURE_NAMES),
            "stable_features": len(FEATURE_NAMES) - drift_alert_count - monitor_count,
            "monitor_features": monitor_count,
            "drift_alert_features": drift_alert_count,
            "prediction_score_psi": score_psi,
            "prediction_score_ks": round(float(score_ks.statistic), 6),
            "prediction_score_wasserstein": round(score_wd, 6),
            "ref_mean_risk_score": round(float(np.mean(scores_ref)), 4),
            "cur_mean_risk_score": round(float(np.mean(scores_cur)), 4),
        },
        "top_shifted_features": feature_reports[:10],
        "mlflow_run_id": None,
    }

    if log_mlflow:
        try:
            tracking_uri = f"sqlite:///{(ROOT_DIR / 'mlflow.db').as_posix()}"
            mlflow.set_tracking_uri(tracking_uri)
            mlflow.set_experiment("guardurl-drift-monitoring")
            with mlflow.start_run(run_name="drift-audit") as run:
                mlflow.log_params(
                    {
                        "reference_rows": len(ref_urls),
                        "comparison_rows": len(cur_urls),
                        "overall_status": overall_status,
                    }
                )
                mlflow.log_metrics(
                    {
                        "prediction_score_psi": score_psi,
                        "prediction_score_wasserstein": round(score_wd, 6),
                        "drift_alert_features": float(drift_alert_count),
                        "monitor_features": float(monitor_count),
                    }
                )
                report["mlflow_run_id"] = run.info.run_id
        except Exception:
            # Keep API responsive even if SQLite lock occurs
            report["mlflow_run_id"] = None

    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="GuardURL Phase 7 Drift Audit")
    parser.add_argument("--max-rows", type=int, default=5000)
    args = parser.parse_args()
    rep = run_drift_analysis(max_ref_rows=args.max_rows, max_cur_rows=args.max_rows)
    print(json.dumps({"overall_status": rep["overall_status"], "summary": rep["summary"]}, indent=2))


if __name__ == "__main__":
    main()
