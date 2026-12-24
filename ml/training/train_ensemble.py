"""Phase 2 Multi-Model Ensemble + Benign Anomaly Detection Training & Evaluation Pipeline.

Trains domain-disjoint out-of-fold stacked learners:
  - LightGBM (gradient boosted trees)
  - XGBoost (exact/hist gradient boosted trees)
  - Random Forest (bagged decision trees)
  - Gradient Boosting (HistGradientBoostingClassifier)
  - CharNeuralScorer (character 3-5-gram TF-IDF + SVD + lexical MLP)
  - BenignAnomalyDetector (unsupervised IsolationForest fitted on benign URLs only)

Combines OOF predictions via a LogisticRegression meta-learner calibrated on validation
and reports full held-out test metrics, hard-benign metrics, confusion matrices, and latency.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import lightgbm as lgb
import mlflow
import numpy as np
import pandas as pd
import xgboost as xgb
from guardurl_features import FEATURE_VERSION, extract
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold

from ml.models.anomaly import BenignAnomalyDetector
from ml.models.char_cnn import CharNeuralScorer
from ml.models.metrics import ProbabilityCalibrator, evaluate_binary_predictions

PROCESSED_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
ROOT_DIR = Path(__file__).resolve().parents[2]
ENSEMBLE_REPORT_PATH = MODELS_DIR / "ensemble_report.json"
ENSEMBLE_BUNDLE_PATH = MODELS_DIR / "ensemble_bundle.joblib"


def _compute_detailed_metrics(
    y_true: np.ndarray,
    probs: np.ndarray,
    *,
    decision_threshold: float = 0.5,
) -> dict[str, Any]:
    y = np.asarray(y_true, dtype=int)
    p = np.asarray(probs, dtype=np.float64)
    pred = (p >= decision_threshold).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)
    eval_summary = evaluate_binary_predictions(
        y,
        p,
        block_threshold=0.80,
        allow_threshold=0.05,
    )["unweighted"]
    return {
        "threshold": round(float(decision_threshold), 4),
        "accuracy": round(float(accuracy_score(y, pred)), 5),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 5),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 5),
        "f1_score": round(float(f1_score(y, pred, zero_division=0)), 5),
        "false_positive_rate": round(float(fpr), 5),
        "false_negative_rate": round(float(fnr), 5),
        "pr_auc": round(float(average_precision_score(y, p)), 5),
        "roc_auc": round(float(roc_auc_score(y, p)), 5),
        "brier_score": round(float(brier_score_loss(y, p)), 5),
        "recall_at_0_1pct_fpr": round(float(eval_summary["fpr_0_1pct"]["recall"]), 5),
        "recall_at_1_0pct_fpr": round(float(eval_summary["fpr_1_0pct"]["recall"]), 5),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def _make_base_builders(seed: int) -> dict[str, Any]:
    return {
        "lightgbm": lambda: lgb.LGBMClassifier(
            objective="binary",
            n_estimators=320,
            learning_rate=0.06,
            num_leaves=48,
            max_depth=9,
            subsample=0.85,
            colsample_bytree=0.85,
            random_state=seed,
            deterministic=True,
            force_col_wise=True,
            n_jobs=1,
            verbosity=-1,
        ),
        "xgboost": lambda: xgb.XGBClassifier(
            n_estimators=300,
            max_depth=7,
            learning_rate=0.06,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            tree_method="hist",
            n_jobs=1,
            random_state=seed,
        ),
        "random_forest": lambda: RandomForestClassifier(
            n_estimators=160,
            max_depth=18,
            min_samples_leaf=2,
            n_jobs=1,
            random_state=seed,
        ),
        "gradient_boosting": lambda: HistGradientBoostingClassifier(
            max_iter=240,
            learning_rate=0.06,
            max_leaf_nodes=48,
            random_state=seed,
        ),
    }


def run_ensemble_training(
    *,
    seed: int = 42,
    n_folds: int = 5,
    log_mlflow: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    train_df = pd.read_parquet(PROCESSED_DIR / "train.parquet")
    val_df = pd.read_parquet(PROCESSED_DIR / "val.parquet")
    test_df = pd.read_parquet(PROCESSED_DIR / "test.parquet")

    train_doms = set(train_df["registered_domain"].astype(str).str.lower())
    val_doms = set(val_df["registered_domain"].astype(str).str.lower())
    test_doms = set(test_df["registered_domain"].astype(str).str.lower())
    if (train_doms & val_doms) or (train_doms & test_doms) or (val_doms & test_doms):
        raise RuntimeError("Domain leakage detected between train, val, and test splits!")

    train_urls = train_df["url"].astype(str).tolist()
    val_urls = val_df["url"].astype(str).tolist()
    test_urls = test_df["url"].astype(str).tolist()

    x_train = np.asarray(extract(train_urls), dtype=np.float32)
    x_val = np.asarray(extract(val_urls), dtype=np.float32)
    x_test = np.asarray(extract(test_urls), dtype=np.float32)

    y_train = train_df["label"].to_numpy(dtype=int)
    y_val = val_df["label"].to_numpy(dtype=int)
    y_test = test_df["label"].to_numpy(dtype=int)
    groups_train = train_df["registered_domain"].astype(str).str.lower().to_numpy()

    builders = _make_base_builders(seed)
    feature_cols = [*builders.keys(), "char_neural", "anomaly_score"]
    oof_matrix = np.zeros((len(y_train), len(feature_cols)), dtype=np.float64)

    gkf = GroupKFold(n_splits=n_folds)
    for tr_idx, va_idx in gkf.split(x_train, y_train, groups=groups_train):
        fold_x_tr, fold_y_tr = x_train[tr_idx], y_train[tr_idx]
        fold_x_va = x_train[va_idx]
        fold_urls_tr = [train_urls[i] for i in tr_idx]
        fold_urls_va = [train_urls[i] for i in va_idx]

        for col_i, (_, make_clf) in enumerate(builders.items()):
            clf = make_clf()
            clf.fit(fold_x_tr, fold_y_tr)
            oof_matrix[va_idx, col_i] = clf.predict_proba(fold_x_va)[:, 1]

        fold_char = CharNeuralScorer(max_iter=20, random_state=seed)
        fold_char.fit(fold_urls_tr, fold_x_tr, fold_y_tr)
        oof_matrix[va_idx, len(builders)] = fold_char.predict_proba(fold_urls_va, fold_x_va)

        fold_anom = BenignAnomalyDetector(contamination=0.03, n_estimators=120, random_state=seed)
        fold_anom.fit(fold_x_tr, fold_y_tr)
        oof_matrix[va_idx, len(builders) + 1] = fold_anom.anomaly_score(fold_x_va)

    # Fit final base models on full train split (never touching val or test)
    final_models: dict[str, Any] = {}
    val_preds: dict[str, np.ndarray] = {}
    test_preds: dict[str, np.ndarray] = {}
    for name, make_clf in builders.items():
        clf = make_clf()
        clf.fit(x_train, y_train)
        final_models[name] = clf
        val_preds[name] = clf.predict_proba(x_val)[:, 1]
        test_preds[name] = clf.predict_proba(x_test)[:, 1]

    char_model = CharNeuralScorer(max_iter=25, random_state=seed)
    char_model.fit(train_urls, x_train, y_train)
    val_preds["char_neural"] = char_model.predict_proba(val_urls, x_val)
    test_preds["char_neural"] = char_model.predict_proba(test_urls, x_test)

    anom_model = BenignAnomalyDetector(contamination=0.03, n_estimators=150, random_state=seed)
    anom_model.fit(x_train, y_train)
    val_preds["anomaly_score"] = anom_model.anomaly_score(x_val)
    test_preds["anomaly_score"] = anom_model.anomaly_score(x_test)

    meta_clf = LogisticRegression(C=1.0, max_iter=500, random_state=seed)
    meta_clf.fit(oof_matrix, y_train)

    x_meta_val = np.column_stack([val_preds[col] for col in feature_cols])
    x_meta_test = np.column_stack([test_preds[col] for col in feature_cols])

    raw_val_ensemble = meta_clf.predict_proba(x_meta_val)[:, 1]
    calibrator = ProbabilityCalibrator("platt").fit(raw_val_ensemble, y_val)

    raw_test_ensemble = meta_clf.predict_proba(x_meta_test)[:, 1]
    cal_test_ensemble = calibrator.predict(raw_test_ensemble)

    # Individual & ensemble held-out test metrics
    model_metrics: dict[str, Any] = {}
    for name in [*builders.keys(), "char_neural"]:
        model_metrics[name] = _compute_detailed_metrics(y_test, test_preds[name])
    model_metrics["anomaly_iforest_unsupervised"] = {
        "roc_auc": round(float(roc_auc_score(y_test, test_preds["anomaly_score"])), 5),
        "pr_auc": round(float(average_precision_score(y_test, test_preds["anomaly_score"])), 5),
        "mean_benign_score": round(float(np.mean(test_preds["anomaly_score"][y_test == 0])), 5),
        "mean_malicious_score": round(float(np.mean(test_preds["anomaly_score"][y_test == 1])), 5),
    }
    model_metrics["stacked_ensemble_calibrated"] = _compute_detailed_metrics(y_test, cal_test_ensemble)

    # Hard-benign view (commoncrawl_cdx path/query benign + all malicious)
    hb_mask = ((test_df["label"] == 1) | (test_df["source"] == "commoncrawl_cdx")).to_numpy()
    hard_benign_metrics = {
        name: _compute_detailed_metrics(y_test[hb_mask], test_preds[name][hb_mask])
        for name in [*builders.keys(), "char_neural"]
    }
    hard_benign_metrics["stacked_ensemble_calibrated"] = _compute_detailed_metrics(
        y_test[hb_mask], cal_test_ensemble[hb_mask]
    )

    # Benchmark ensemble latency (single & batch-64)
    sample_batch = test_urls[:64]
    xb_64 = np.asarray(extract(sample_batch), dtype=np.float32)
    t_b0 = time.perf_counter()
    _ = _predict_ensemble_batch(
        sample_batch, xb_64, final_models, char_model, anom_model, meta_clf, calibrator, builders
    )
    batch_ms = (time.perf_counter() - t_b0) * 1000.0

    t_s0 = time.perf_counter()
    for i in range(25):
        u_one = [test_urls[i]]
        x_one = np.asarray(extract(u_one), dtype=np.float32)
        _ = _predict_ensemble_batch(
            u_one, x_one, final_models, char_model, anom_model, meta_clf, calibrator, builders
        )
    single_avg_ms = ((time.perf_counter() - t_s0) * 1000.0) / 25.0

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "feature_version": FEATURE_VERSION,
        "feature_cols": feature_cols,
        "tabular_models": final_models,
        "char_neural": char_model,
        "anomaly_detector": anom_model,
        "meta_clf": meta_clf,
        "calibrator": calibrator,
        "meta_weights": {
            col: round(float(w), 5)
            for col, w in zip(feature_cols, meta_clf.coef_[0], strict=True)
        },
    }
    joblib.dump(bundle, ENSEMBLE_BUNDLE_PATH)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "duration_seconds": round(time.perf_counter() - started, 2),
        "seed": seed,
        "n_oof_folds": n_folds,
        "domain_disjoint_verified": True,
        "splits": {
            "train_rows": int(len(train_df)),
            "val_rows": int(len(val_df)),
            "test_rows": int(len(test_df)),
            "hard_benign_view_rows": int(np.sum(hb_mask)),
        },
        "meta_weights": bundle["meta_weights"],
        "test_metrics": model_metrics,
        "hard_benign_metrics": hard_benign_metrics,
        "latency_ms": {
            "single_url_avg": round(single_avg_ms, 3),
            "batch_64_total": round(batch_ms, 3),
            "batch_64_per_url": round(batch_ms / 64.0, 3),
        },
        "mlflow_run_id": None,
    }

    if log_mlflow:
        try:
            tracking_uri = f"sqlite:///{(ROOT_DIR / 'mlflow.db').as_posix()}"
            mlflow.set_tracking_uri(tracking_uri)
            mlflow.set_experiment("guardurl-ensemble-ml")
            with mlflow.start_run(run_name="oof-stacked-ensemble") as run:
                mlflow.log_params({"seed": seed, "n_folds": n_folds, "feature_version": FEATURE_VERSION})
                ens = model_metrics["stacked_ensemble_calibrated"]
                mlflow.log_metrics(
                    {
                        "ensemble_pr_auc": float(ens["pr_auc"]),
                        "ensemble_roc_auc": float(ens["roc_auc"]),
                        "ensemble_f1": float(ens["f1_score"]),
                        "ensemble_fpr": float(ens["false_positive_rate"]),
                        "ensemble_brier": float(ens["brier_score"]),
                    }
                )
                report["mlflow_run_id"] = run.info.run_id
        except Exception:
            report["mlflow_run_id"] = None

    ENSEMBLE_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _predict_ensemble_batch(
    urls: list[str],
    x_lex: np.ndarray,
    tabular_models: dict[str, Any],
    char_model: CharNeuralScorer,
    anom_model: BenignAnomalyDetector,
    meta_clf: LogisticRegression,
    calibrator: ProbabilityCalibrator,
    builders: dict[str, Any],
) -> np.ndarray:
    cols = [tabular_models[n].predict_proba(x_lex)[:, 1] for n in builders]
    cols.append(char_model.predict_proba(urls, x_lex))
    cols.append(anom_model.anomaly_score(x_lex))
    raw = meta_clf.predict_proba(np.column_stack(cols))[:, 1]
    return calibrator.predict(raw)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate GuardURL Phase 2 Ensemble ML")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--no-mlflow", action="store_true")
    args = parser.parse_args()
    rep = run_ensemble_training(seed=args.seed, n_folds=args.folds, log_mlflow=not args.no_mlflow)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
