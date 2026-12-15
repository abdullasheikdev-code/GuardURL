"""Reproducible training pipeline for GuardURL fast-path LightGBM + baseline + ablation."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any

import joblib
import lightgbm as lgb
import matplotlib
import mlflow
import numpy as np
import optuna
import pandas as pd
import shap
from dotenv import load_dotenv
from guardurl_features import FEATURE_NAMES, FEATURE_VERSION, extract
from sklearn.calibration import calibration_curve
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.models.metrics import (
    ProbabilityCalibrator,
    derive_operating_thresholds,
    domain_bootstrap_ci,
    evaluate_binary_predictions,
    evaluate_operating_point,
)

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROCESSED_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
DEFAULT_EXPERIMENT = "guardurl-fast-path"

_URL_USERINFO_RE = re.compile(r"(https?://)([^/@\s]+@)", re.IGNORECASE)


def _redact_url_credentials(url: str) -> str:
    return _URL_USERINFO_RE.sub(r"\1***:***@", url)


def _tune_lightgbm(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int,
    n_trials: int,
    timeout_sec: int,
) -> tuple[lgb.LGBMClassifier, dict[str, Any]]:
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    sampler = optuna.samplers.TPESampler(seed=seed)
    study = optuna.create_study(direction="maximize", sampler=sampler)

    min_child_high = max(15, min(100, len(y_train) // 3))

    def objective(trial: optuna.Trial) -> float:
        params = {
            "objective": "binary",
            "metric": "binary_logloss",
            "boosting_type": "gbdt",
            "n_estimators": 600,
            "learning_rate": trial.suggest_float("learning_rate", 0.02, 0.2, log=True),
            "num_leaves": trial.suggest_int("num_leaves", 15, 95),
            "max_depth": trial.suggest_int("max_depth", 4, 12),
            "min_child_samples": trial.suggest_int("min_child_samples", 10, min_child_high),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-4, 5.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 1e-4, 5.0, log=True),
            "random_state": seed,
            "deterministic": True,
            "force_col_wise": True,
            "n_jobs": 1,
            "verbosity": -1,
        }
        clf = lgb.LGBMClassifier(**params)
        clf.fit(
            x_train,
            y_train,
            eval_set=[(x_val, y_val)],
            callbacks=[lgb.early_stopping(50, verbose=False)],
        )
        val_probs = clf.predict_proba(x_val)[:, 1]
        return float(average_precision_score(y_val, val_probs))

    study.optimize(objective, n_trials=n_trials, timeout=timeout_sec)

    best_params = {
        "objective": "binary",
        "metric": "binary_logloss",
        "boosting_type": "gbdt",
        "n_estimators": 600,
        **study.best_params,
        "random_state": seed,
        "deterministic": True,
        "force_col_wise": True,
        "n_jobs": 1,
        "verbosity": -1,
    }
    final_clf = lgb.LGBMClassifier(**best_params)
    final_clf.fit(
        x_train,
        y_train,
        eval_set=[(x_val, y_val)],
        callbacks=[lgb.early_stopping(50, verbose=False)],
    )
    best_params["best_iteration"] = int(final_clf.best_iteration_ or final_clf.n_estimators)
    return final_clf, best_params


def _plot_calibration(
    y_test: np.ndarray,
    raw_probs: np.ndarray,
    iso_probs: np.ndarray,
    platt_probs: np.ndarray,
    out_path: Path,
) -> None:
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.plot([0, 1], [0, 1], "k--", label="Perfectly calibrated")
    for label, probs in (
        ("LightGBM (uncalibrated)", raw_probs),
        ("LightGBM + Isotonic", iso_probs),
        ("LightGBM + Platt", platt_probs),
    ):
        frac_pos, mean_pred = calibration_curve(y_test, probs, n_bins=10, strategy="uniform")
        brier = brier_score_loss(y_test, probs)
        ax.plot(mean_pred, frac_pos, marker="o", label=f"{label} (Brier={brier:.4f})")
    ax.set_xlabel("Mean predicted probability")
    ax.set_ylabel("Fraction of positives")
    ax.set_title("GuardURL Fast-Path Calibration Curve (Held-out Test)")
    ax.legend(loc="best", fontsize=8)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def _fit_calibrator_with_parity_guard(
    p_val_raw: np.ndarray,
    y_val: np.ndarray,
) -> tuple[ProbabilityCalibrator, dict[str, Any]]:
    """Fit isotonic and Platt on validation; select Platt if isotonic violates <1e-5 ONNX parity."""
    iso_cal = ProbabilityCalibrator("isotonic").fit(p_val_raw, y_val)
    platt_cal = ProbabilityCalibrator("platt").fit(p_val_raw, y_val)

    brier_val_raw = float(brier_score_loss(y_val, p_val_raw))
    brier_val_iso = float(brier_score_loss(y_val, iso_cal.predict(p_val_raw)))
    brier_val_platt = float(brier_score_loss(y_val, platt_cal.predict(p_val_raw)))

    iso_meta = iso_cal.to_metadata()
    xs = np.asarray(iso_meta.get("x_thresholds", [0.0, 1.0]), dtype=np.float64)
    ys = np.asarray(iso_meta.get("y_thresholds", [0.0, 1.0]), dtype=np.float64)
    dx = np.diff(xs)
    dy = np.diff(ys)
    max_iso_slope = (
        float(np.max(np.where(dx > 0, dy / np.maximum(dx, 1e-12), 0.0))) if len(dx) else 0.0
    )
    iso_parity_safe = max_iso_slope <= 10.0

    if brier_val_iso <= brier_val_platt and iso_parity_safe:
        best_cal = iso_cal
        reason = "lowest validation Brier with Lipschitz slope <= 10.0 for ONNX float32 parity"
    else:
        best_cal = platt_cal
        reason = (
            "lowest validation Brier"
            if brier_val_platt < brier_val_iso
            else (
                f"Platt selected for ONNX float32 <1e-5 parity stability "
                f"(isotonic max_slope={max_iso_slope:.1f} > 10.0 despite val Brier "
                f"{brier_val_iso:.4f} vs {brier_val_platt:.4f})"
            )
        )

    meta = {
        **best_cal.to_metadata(),
        "val_brier_uncalibrated": round(brier_val_raw, 6),
        "val_brier_isotonic": round(brier_val_iso, 6),
        "val_brier_platt": round(brier_val_platt, 6),
        "max_isotonic_slope": round(max_iso_slope, 4),
        "selected_method": best_cal.method,
        "selection_reason": reason,
    }
    return best_cal, meta


def _compute_shap_artifacts(
    model: lgb.LGBMClassifier,
    x_test: np.ndarray,
    out_png: Path | None,
    *,
    seed: int,
    max_samples: int = 1500,
    feature_names: tuple[str, ...] = FEATURE_NAMES,
) -> list[dict[str, float | str]]:
    rng = np.random.default_rng(seed)
    n_rows = len(x_test)
    if n_rows > max_samples:
        idx = rng.choice(n_rows, size=max_samples, replace=False)
        sample_x = x_test[idx]
    else:
        sample_x = x_test

    explainer = shap.TreeExplainer(model)
    shap_vals = explainer.shap_values(sample_x)
    if isinstance(shap_vals, list):
        shap_matrix = np.asarray(shap_vals[1], dtype=np.float64)
    elif getattr(shap_vals, "ndim", 2) == 3:
        shap_matrix = np.asarray(shap_vals[:, :, 1], dtype=np.float64)
    else:
        shap_matrix = np.asarray(shap_vals, dtype=np.float64)

    mean_abs = np.abs(shap_matrix).mean(axis=0)
    ranked = sorted(
        [
            {"feature": name, "mean_abs_shap": round(float(val), 6)}
            for name, val in zip(feature_names, mean_abs, strict=True)
        ],
        key=lambda item: float(item["mean_abs_shap"]),
        reverse=True,
    )

    if out_png is not None:
        sample_df = pd.DataFrame(sample_x, columns=list(feature_names))
        plt.figure(figsize=(8, 6))
        shap.summary_plot(shap_matrix, sample_df, show=False, max_display=15)
        plt.tight_layout()
        plt.savefig(out_png, dpi=150)
        plt.close()

    return ranked


def _compute_fp_concentration(
    test_df: pd.DataFrame,
    probs: np.ndarray,
    *,
    block_threshold: float,
) -> dict[str, Any]:
    work = test_df.reset_index(drop=True).copy()
    work["prob"] = probs
    cc_fp = work[(work["label"] == 0) & (work["source"] == "commoncrawl_cdx") & (work["prob"] >= block_threshold)]
    total_fp = int(len(work[(work["label"] == 0) & (work["prob"] >= block_threshold)]))
    total_cc_fp = int(len(cc_fp))
    top5_series = cc_fp["registered_domain"].value_counts().head(5)
    top5 = [{"registered_domain": str(dom), "fp_count": int(cnt)} for dom, cnt in top5_series.items()]
    top5_sum = sum(int(item["fp_count"]) for item in top5)
    return {
        "block_threshold": round(float(block_threshold), 6),
        "total_test_fps": total_fp,
        "total_commoncrawl_fps": total_cc_fp,
        "top5_commoncrawl_fp_sum": top5_sum,
        "top5_commoncrawl_fp_share": round(top5_sum / total_cc_fp, 6) if total_cc_fp > 0 else 0.0,
        "top5_domains": top5,
    }


def _compute_split_benign_shift(
    val_df: pd.DataFrame,
    p_val: np.ndarray,
    test_df: pd.DataFrame,
    p_test: np.ndarray,
) -> dict[str, Any]:
    def _one(df: pd.DataFrame, p: np.ndarray) -> dict[str, float]:
        w = df.reset_index(drop=True)
        ben = w["label"].to_numpy() == 0
        cc = (w["source"].to_numpy() == "commoncrawl_cdx") & ben
        tr = (w["source"].to_numpy() == "tranco") & ben
        return {
            "brier": round(float(brier_score_loss(w["label"].to_numpy(), p)), 6),
            "cc_share_of_benign": round(float(cc.sum() / max(1, int(ben.sum()))), 6),
            "benign_mean_prob": round(float(p[ben].mean()), 6) if ben.any() else 0.0,
            "cc_mean_prob": round(float(p[cc].mean()), 6) if cc.any() else 0.0,
            "tranco_mean_prob": round(float(p[tr].mean()), 6) if tr.any() else 0.0,
        }

    return {"val": _one(val_df, p_val), "test": _one(test_df, p_test)}


def _error_analysis(
    test_df: pd.DataFrame,
    x_test: np.ndarray,
    probs: np.ndarray,
    *,
    block_threshold: float,
    allow_threshold: float,
) -> dict[str, Any]:
    work = test_df.reset_index(drop=True).copy()
    work["prob"] = probs

    # Top false positives (benign predicted highest)
    fp_df = (
        work[work["label"] == 0]
        .sort_values("prob", ascending=False)
        .head(10)
    )
    fn_df = (
        work[work["label"] == 1]
        .sort_values("prob", ascending=True)
        .head(10)
    )

    feat_idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    def _summarize_rows(sub: pd.DataFrame) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for row_idx, row in sub.iterrows():
            feats = x_test[int(row_idx)]
            items.append(
                {
                    "url": _redact_url_credentials(str(row["url"])),
                    "source": str(row["source"]),
                    "registered_domain": str(row["registered_domain"]),
                    "prob": round(float(row["prob"]), 6),
                    "url_length": int(feats[feat_idx["url_length"]]),
                    "path_length": int(feats[feat_idx["path_length"]]),
                    "subdomain_depth": int(feats[feat_idx["subdomain_depth"]]),
                    "suspicious_keywords": int(feats[feat_idx["suspicious_keyword_count"]]),
                    "brand_hits": int(feats[feat_idx["brand_in_subdomain_or_path"]]),
                }
            )
        return items

    per_source: dict[str, dict[str, Any]] = {}
    for src, grp in work.groupby("source"):
        y_s = grp["label"].to_numpy()
        p_s = grp["prob"].to_numpy()
        is_mal = int((y_s == 1).sum()) > int((y_s == 0).sum())
        if is_mal:
            rate_name = "recall_at_allow"
            rate_val = float((p_s >= allow_threshold).mean())
        else:
            rate_name = "fpr_at_block"
            rate_val = float((p_s >= block_threshold).mean())
        per_source[str(src)] = {
            "count": int(len(grp)),
            "label": 1 if is_mal else 0,
            "mean_prob": round(float(p_s.mean()), 6),
            rate_name: round(rate_val, 6),
        }

    return {
        "top_false_positives": _summarize_rows(fp_df),
        "top_false_negatives": _summarize_rows(fn_df),
        "per_source": per_source,
    }


def run_training(
    *,
    data_dir: Path,
    output_dir: Path,
    seed: int = 42,
    n_trials: int = 25,
    timeout_sec: int = 120,
    tracking_uri: str | None = None,
    enable_mlflow: bool = True,
) -> dict[str, Any]:
    """Run full reproducible Phase 2 training, calibration, ablation, SHAP, and MLflow logging."""
    np.random.seed(seed)
    output_dir.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_parquet(data_dir / "train.parquet")
    val_df = pd.read_parquet(data_dir / "val.parquet")
    test_df = pd.read_parquet(data_dir / "test.parquet")

    x_train = np.asarray(extract(train_df["url"].tolist()), dtype=np.float32)
    y_train = train_df["label"].to_numpy(dtype=np.int64)
    x_val = np.asarray(extract(val_df["url"].tolist()), dtype=np.float32)
    y_val = val_df["label"].to_numpy(dtype=np.int64)
    x_test = np.asarray(extract(test_df["url"].tolist()), dtype=np.float32)
    y_test = test_df["label"].to_numpy(dtype=np.int64)

    # 1. Baseline: Logistic Regression on scaled lexical features
    baseline = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("lr", LogisticRegression(max_iter=1000, random_state=seed)),
        ]
    )
    baseline.fit(x_train, y_train)
    p_base_val = baseline.predict_proba(x_val)[:, 1]
    p_base_test = baseline.predict_proba(x_test)[:, 1]
    base_thr = derive_operating_thresholds(y_val, p_base_val)
    base_metrics = evaluate_binary_predictions(
        y_test,
        p_base_test,
        block_threshold=base_thr["block_threshold"],
        allow_threshold=base_thr["allow_threshold"],
    )

    # 2. Main Model: Optuna-tuned LightGBM with early stopping on validation set only
    lgbm_model, best_params = _tune_lightgbm(
        x_train,
        y_train,
        x_val,
        y_val,
        seed=seed,
        n_trials=n_trials,
        timeout_sec=timeout_sec,
    )
    p_lgbm_val_raw = lgbm_model.predict_proba(x_val)[:, 1]
    p_lgbm_test_raw = lgbm_model.predict_proba(x_test)[:, 1]

    # 3. Calibration comparison on validation set with ONNX parity guard
    iso_cal = ProbabilityCalibrator("isotonic").fit(p_lgbm_val_raw, y_val)
    platt_cal = ProbabilityCalibrator("platt").fit(p_lgbm_val_raw, y_val)
    best_cal, cal_meta = _fit_calibrator_with_parity_guard(p_lgbm_val_raw, y_val)
    p_lgbm_val_cal = best_cal.predict(p_lgbm_val_raw)
    p_lgbm_test_cal = best_cal.predict(p_lgbm_test_raw)

    raw_thr = derive_operating_thresholds(y_val, p_lgbm_val_raw)
    cal_thr = derive_operating_thresholds(y_val, p_lgbm_val_cal)

    lgbm_raw_metrics = evaluate_binary_predictions(
        y_test,
        p_lgbm_test_raw,
        block_threshold=raw_thr["block_threshold"],
        allow_threshold=raw_thr["allow_threshold"],
    )
    lgbm_cal_metrics = evaluate_binary_predictions(
        y_test,
        p_lgbm_test_cal,
        block_threshold=cal_thr["block_threshold"],
        allow_threshold=cal_thr["allow_threshold"],
    )

    # 4. Host-only ablation (leakage check against bare-domain vs path-presence cheat)
    x_train_host = np.asarray(extract(train_df["url"].tolist(), host_only=True), dtype=np.float32)
    x_val_host = np.asarray(extract(val_df["url"].tolist(), host_only=True), dtype=np.float32)
    x_test_host = np.asarray(extract(test_df["url"].tolist(), host_only=True), dtype=np.float32)

    host_params = {k: v for k, v in best_params.items() if k != "best_iteration"}
    host_model = lgb.LGBMClassifier(**host_params)
    host_model.fit(
        x_train_host,
        y_train,
        eval_set=[(x_val_host, y_val)],
        callbacks=[lgb.early_stopping(50, verbose=False)],
    )
    p_host_val = host_model.predict_proba(x_val_host)[:, 1]
    p_host_test = host_model.predict_proba(x_test_host)[:, 1]
    host_thr = derive_operating_thresholds(y_val, p_host_val)
    host_metrics = evaluate_binary_predictions(
        y_test,
        p_host_test,
        block_threshold=host_thr["block_threshold"],
        allow_threshold=host_thr["allow_threshold"],
    )

    # 5. TLD dependence ablation: retrain LightGBM without tld_category (same seed + tuning budget)
    keep_no_tld = [i for i, name in enumerate(FEATURE_NAMES) if name != "tld_category"]
    no_tld_names = tuple(name for name in FEATURE_NAMES if name != "tld_category")
    no_tld_model, _ = _tune_lightgbm(
        x_train[:, keep_no_tld],
        y_train,
        x_val[:, keep_no_tld],
        y_val,
        seed=seed,
        n_trials=n_trials,
        timeout_sec=timeout_sec,
    )
    p_notld_val_raw = no_tld_model.predict_proba(x_val[:, keep_no_tld])[:, 1]
    p_notld_test_raw = no_tld_model.predict_proba(x_test[:, keep_no_tld])[:, 1]
    notld_cal, _ = _fit_calibrator_with_parity_guard(p_notld_val_raw, y_val)
    p_notld_val_cal = notld_cal.predict(p_notld_val_raw)
    p_notld_test_cal = notld_cal.predict(p_notld_test_raw)
    notld_thr = derive_operating_thresholds(y_val, p_notld_val_cal)
    no_tld_metrics = evaluate_binary_predictions(
        y_test,
        p_notld_test_cal,
        block_threshold=notld_thr["block_threshold"],
        allow_threshold=notld_thr["allow_threshold"],
    )
    no_tld_shap_top = _compute_shap_artifacts(
        no_tld_model,
        x_test[:, keep_no_tld],
        output_dir / "shap_summary_no_tld.png",
        seed=seed,
        feature_names=no_tld_names,
    )

    # 6. Hard-benign view (commoncrawl_cdx path/query benign only + all malicious on test)
    hard_mask = ((test_df["source"] == "commoncrawl_cdx") | (test_df["label"] == 1)).to_numpy()
    hard_benign_view: dict[str, Any] = {
        "rows": int(hard_mask.sum()),
        "malicious": int((y_test[hard_mask] == 1).sum()),
        "benign_commoncrawl_cdx": int((y_test[hard_mask] == 0).sum()),
        "models": {},
    }
    if int((y_test[hard_mask] == 0).sum()) > 0 and int((y_test[hard_mask] == 1).sum()) > 0:
        for model_key, probs_arr, thr_dict in (
            ("baseline_logreg", p_base_test, base_thr),
            ("host_only_ablation", p_host_test, host_thr),
            ("lightgbm_uncalibrated", p_lgbm_test_raw, raw_thr),
            ("lightgbm_calibrated", p_lgbm_test_cal, cal_thr),
            ("no_tld_category_ablation", p_notld_test_cal, notld_thr),
        ):
            hard_benign_view["models"][model_key] = evaluate_binary_predictions(
                y_test[hard_mask],
                probs_arr[hard_mask],
                block_threshold=thr_dict["block_threshold"],
                allow_threshold=thr_dict["allow_threshold"],
            )

    # 7. Domain-level bootstrap 95% CIs (1000 iterations on full test set, reduced on tiny fixtures)
    n_boot = 1000 if len(test_df) >= 500 else 50
    bootstrap_ci = domain_bootstrap_ci(
        y_test,
        {
            "baseline_logreg": p_base_test,
            "host_only_ablation": p_host_test,
            "lightgbm_calibrated": p_lgbm_test_cal,
        },
        test_df["registered_domain"].tolist(),
        n_boot=n_boot,
        seed=seed,
    )

    # 8. Threshold audit (val vs test operating points + shift) & top-5 FP concentration
    threshold_audit = {
        "val_operating_point": evaluate_operating_point(
            y_val,
            p_lgbm_val_cal,
            allow_threshold=cal_thr["allow_threshold"],
            block_threshold=cal_thr["block_threshold"],
        ),
        "test_operating_point": evaluate_operating_point(
            y_test,
            p_lgbm_test_cal,
            allow_threshold=cal_thr["allow_threshold"],
            block_threshold=cal_thr["block_threshold"],
        ),
        "val_vs_test_shift": _compute_split_benign_shift(val_df, p_lgbm_val_cal, test_df, p_lgbm_test_cal),
    }
    fp_concentration = _compute_fp_concentration(
        test_df, p_lgbm_test_cal, block_threshold=cal_thr["block_threshold"]
    )

    # 9. Calibration plot, SHAP, and error analysis
    cal_plot_path = output_dir / "calibration_curve.png"
    _plot_calibration(
        y_test,
        p_lgbm_test_raw,
        iso_cal.predict(p_lgbm_test_raw),
        platt_cal.predict(p_lgbm_test_raw),
        cal_plot_path,
    )

    shap_plot_path = output_dir / "shap_summary.png"
    shap_top = _compute_shap_artifacts(lgbm_model, x_test, shap_plot_path, seed=seed)

    err_analysis = _error_analysis(
        test_df,
        x_test,
        p_lgbm_test_cal,
        block_threshold=cal_thr["block_threshold"],
        allow_threshold=cal_thr["allow_threshold"],
    )

    thresholds_payload = {
        "feature_version": FEATURE_VERSION,
        "calibration": cal_meta,
        **cal_thr,
        "uncertain_share_test_arch_030_070": round(
            float(lgbm_cal_metrics["uncertain_share_arch_030_070"]), 6
        ),
        "uncertain_share_test_recommended": round(
            float(lgbm_cal_metrics["uncertain_share_recommended"]), 6
        ),
    }

    report: dict[str, Any] = {
        "seed": seed,
        "feature_version": FEATURE_VERSION,
        "split_counts": {
            "train": {"rows": len(train_df), "malicious": int((y_train == 1).sum())},
            "val": {"rows": len(val_df), "malicious": int((y_val == 1).sum())},
            "test": {"rows": len(test_df), "malicious": int((y_test == 1).sum())},
        },
        "best_params": best_params,
        "metrics": {
            "baseline_logreg": base_metrics,
            "host_only_ablation": host_metrics,
            "lightgbm_uncalibrated": lgbm_raw_metrics,
            "lightgbm_calibrated": lgbm_cal_metrics,
            "no_tld_category_ablation": no_tld_metrics,
        },
        "hard_benign_view": hard_benign_view,
        "domain_bootstrap_95ci": bootstrap_ci,
        "threshold_audit": threshold_audit,
        "fp_concentration": fp_concentration,
        "thresholds": thresholds_payload,
        "shap_top_features": shap_top,
        "no_tld_shap_top_features": no_tld_shap_top,
        "error_analysis": err_analysis,
    }

    # Save artifacts in output_dir (ml/models)
    joblib.dump(lgbm_model, output_dir / "lightgbm_fast.joblib")
    joblib.dump(best_cal, output_dir / "calibrator.joblib")
    joblib.dump(baseline, output_dir / "baseline_logreg.joblib")
    (output_dir / "thresholds.json").write_text(
        json.dumps(thresholds_payload, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "evaluation_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )

    if enable_mlflow:
        uri = tracking_uri or os.getenv("MLFLOW_TRACKING_URI") or "sqlite:///mlflow.db"
        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment(DEFAULT_EXPERIMENT)
        with mlflow.start_run(run_name="fast-path-lightgbm") as run:
            mlflow.log_params({k: str(v) for k, v in best_params.items()})
            mlflow.log_param("calibration_method", best_cal.method)
            mlflow.log_param("feature_version", FEATURE_VERSION)

            for prefix, m in (
                ("baseline", base_metrics["unweighted"]),
                ("host_ablation", host_metrics["unweighted"]),
                ("no_tld_ablation", no_tld_metrics["unweighted"]),
                ("lgbm_raw", lgbm_raw_metrics["unweighted"]),
                ("lgbm_cal", lgbm_cal_metrics["unweighted"]),
                ("lgbm_cal_prior1pct", lgbm_cal_metrics["reweighted_1pct_prior"]),
            ):
                mlflow.log_metrics(
                    {
                        f"{prefix}_pr_auc": m["pr_auc"],
                        f"{prefix}_roc_auc": m["roc_auc"],
                        f"{prefix}_brier": m["brier_score"],
                        f"{prefix}_recall_at_0_1pct_fpr": m["fpr_0_1pct"]["recall"],
                        f"{prefix}_precision_at_0_1pct_fpr": m["fpr_0_1pct"]["precision"],
                        f"{prefix}_recall_at_1_0pct_fpr": m["fpr_1_0pct"]["recall"],
                        f"{prefix}_precision_at_1_0pct_fpr": m["fpr_1_0pct"]["precision"],
                    }
                )
            if "lightgbm_calibrated" in hard_benign_view["models"]:
                hb_cal = hard_benign_view["models"]["lightgbm_calibrated"]["unweighted"]
                mlflow.log_metrics(
                    {
                        "hard_benign_lgbm_pr_auc": hb_cal["pr_auc"],
                        "hard_benign_lgbm_recall_at_0_1pct_fpr": hb_cal["fpr_0_1pct"]["recall"],
                        "hard_benign_lgbm_recall_at_1_0pct_fpr": hb_cal["fpr_1_0pct"]["recall"],
                    }
                )
            mlflow.log_metric(
                "uncertain_share_arch_030_070", lgbm_cal_metrics["uncertain_share_arch_030_070"]
            )
            mlflow.log_metric(
                "uncertain_share_recommended", lgbm_cal_metrics["uncertain_share_recommended"]
            )
            mlflow.log_artifact(str(cal_plot_path))
            mlflow.log_artifact(str(shap_plot_path))
            mlflow.log_artifact(str(output_dir / "shap_summary_no_tld.png"))
            mlflow.log_artifact(str(output_dir / "thresholds.json"))
            mlflow.log_artifact(str(output_dir / "evaluation_report.json"))
            report["mlflow_run_id"] = run.info.run_id
            report["mlflow_tracking_uri"] = uri
            (output_dir / "evaluation_report.json").write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train GuardURL fast-path LightGBM model.")
    parser.add_argument("--data-dir", type=Path, default=PROCESSED_DIR)
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trials", type=int, default=25)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--no-mlflow", action="store_true")
    args = parser.parse_args(argv)

    load_dotenv(override=False)
    report = run_training(
        data_dir=args.data_dir,
        output_dir=args.output_dir,
        seed=args.seed,
        n_trials=args.trials,
        timeout_sec=args.timeout,
        enable_mlflow=not args.no_mlflow,
    )
    cal_m = report["metrics"]["lightgbm_calibrated"]["unweighted"]
    host_m = report["metrics"]["host_only_ablation"]["unweighted"]
    notld_m = report["metrics"]["no_tld_category_ablation"]["unweighted"]
    print(
        f"[train_fast] Calibrated LightGBM Test PR-AUC={cal_m['pr_auc']:.4f} "
        f"ROC-AUC={cal_m['roc_auc']:.4f} Brier={cal_m['brier_score']:.4f}"
    )
    print(
        f"[train_fast] Host-Only Ablation Test PR-AUC={host_m['pr_auc']:.4f} "
        f"ROC-AUC={host_m['roc_auc']:.4f}"
    )
    print(
        f"[train_fast] No-TLD Ablation Test PR-AUC={notld_m['pr_auc']:.4f} "
        f"ROC-AUC={notld_m['roc_auc']:.4f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
