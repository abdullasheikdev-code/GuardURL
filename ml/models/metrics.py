"""Evaluation metrics, realistic-prior reweighting, calibration, and thresholding helpers."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)


def _logit(probs: np.ndarray) -> np.ndarray:
    clipped = np.clip(probs.astype(np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(clipped / (1.0 - clipped))


class ProbabilityCalibrator:
    """Supports isotonic or Platt probability calibration fitted on validation only."""

    def __init__(self, method: str) -> None:
        self.method = method
        self.iso: IsotonicRegression | None = None
        self.platt: LogisticRegression | None = None

    def fit(self, probs_val: np.ndarray, y_val: np.ndarray) -> ProbabilityCalibrator:
        p = np.asarray(probs_val, dtype=np.float64)
        y = np.asarray(y_val, dtype=np.int64)
        if self.method == "isotonic":
            self.iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
            self.iso.fit(p, y)
        elif self.method == "platt":
            self.platt = LogisticRegression(random_state=42)
            self.platt.fit(_logit(p).reshape(-1, 1), y)
        else:
            raise ValueError(f"Unsupported calibration method: {self.method}")
        return self

    def predict(self, probs: np.ndarray) -> np.ndarray:
        p = np.asarray(probs, dtype=np.float64)
        if self.method == "isotonic":
            if self.iso is None:
                raise RuntimeError("Calibrator not fitted")
            return np.clip(self.iso.predict(p), 0.0, 1.0)
        if self.platt is None:
            raise RuntimeError("Calibrator not fitted")
        return np.clip(self.platt.predict_proba(_logit(p).reshape(-1, 1))[:, 1], 0.0, 1.0)

    def to_metadata(self) -> dict[str, Any]:
        if self.method == "platt" and self.platt is not None:
            return {
                "method": "platt",
                "coef": float(self.platt.coef_[0][0]),
                "intercept": float(self.platt.intercept_[0]),
            }
        if self.method == "isotonic" and self.iso is not None:
            return {
                "method": "isotonic",
                "x_thresholds": [float(v) for v in self.iso.X_thresholds_],
                "y_thresholds": [float(v) for v in self.iso.y_thresholds_],
            }
        return {"method": self.method}


def compute_prior_weights(y_true: np.ndarray, target_positive_prior: float = 0.01) -> np.ndarray:
    """Compute sample weights reweighting binary labels to target_positive_prior."""
    y = np.asarray(y_true, dtype=np.int64)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return np.ones(len(y), dtype=np.float64)
    w_pos = (target_positive_prior * len(y)) / n_pos
    w_neg = ((1.0 - target_positive_prior) * len(y)) / n_neg
    return np.where(y == 1, w_pos, w_neg).astype(np.float64)


def recall_precision_at_fpr(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    target_fpr: float,
    *,
    sample_weight: np.ndarray | None = None,
) -> dict[str, float]:
    """Find highest-recall operating point whose FPR <= target_fpr."""
    fpr, tpr, thresholds = roc_curve(y_true, y_prob, sample_weight=sample_weight)
    valid_idx = np.where(fpr <= target_fpr)[0]
    if len(valid_idx) == 0:
        idx = 0
    else:
        idx = int(valid_idx[-1])

    thr = float(thresholds[idx]) if idx < len(thresholds) else 1.0
    if not np.isfinite(thr):
        thr = 1.0 + 1e-6

    preds = (y_prob >= thr).astype(np.int64)
    y = np.asarray(y_true, dtype=np.int64)
    w = sample_weight if sample_weight is not None else np.ones(len(y), dtype=np.float64)

    tp = float(w[(preds == 1) & (y == 1)].sum())
    fp = float(w[(preds == 1) & (y == 0)].sum())
    fn = float(w[(preds == 0) & (y == 1)].sum())
    tn = float(w[(preds == 0) & (y == 0)].sum())

    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    actual_fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "threshold": thr,
        "recall": float(recall),
        "precision": float(precision),
        "actual_fpr": float(actual_fpr),
    }


def evaluate_binary_predictions(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    *,
    block_threshold: float,
    allow_threshold: float,
    realistic_prior: float = 0.01,
) -> dict[str, Any]:
    """Compute unweighted and prior-reweighted metrics + confusion matrices."""
    y = np.asarray(y_true, dtype=np.int64)
    p = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    weights = compute_prior_weights(y, target_positive_prior=realistic_prior)

    def _suite(sw: np.ndarray | None) -> dict[str, Any]:
        pr_auc = float(average_precision_score(y, p, sample_weight=sw))
        roc_auc = float(roc_auc_score(y, p, sample_weight=sw))
        brier = float(brier_score_loss(y, p, sample_weight=sw))
        op_01 = recall_precision_at_fpr(y, p, 0.001, sample_weight=sw)
        op_10 = recall_precision_at_fpr(y, p, 0.010, sample_weight=sw)
        return {
            "pr_auc": pr_auc,
            "roc_auc": roc_auc,
            "brier_score": brier,
            "fpr_0_1pct": op_01,
            "fpr_1_0pct": op_10,
        }

    block_preds = (p >= block_threshold).astype(np.int64)
    allow_preds = (p >= allow_threshold).astype(np.int64)
    cm_block = confusion_matrix(y, block_preds, labels=[0, 1]).tolist()
    cm_allow = confusion_matrix(y, allow_preds, labels=[0, 1]).tolist()

    arch_band_share = float(((p >= 0.30) & (p <= 0.70)).mean())
    rec_band_share = float(((p >= allow_threshold) & (p < block_threshold)).mean())

    return {
        "unweighted": _suite(None),
        "reweighted_1pct_prior": _suite(weights),
        "confusion_matrix_at_block": cm_block,
        "confusion_matrix_at_allow": cm_allow,
        "uncertain_share_arch_030_070": arch_band_share,
        "uncertain_share_recommended": rec_band_share,
    }


def derive_operating_thresholds(
    y_val: np.ndarray,
    p_val: np.ndarray,
    *,
    target_block_precision_1pct: float = 0.90,
    realistic_prior: float = 0.01,
    target_allow_recall: float = 0.99,
    arch_uncertain_band: tuple[float, float] = (0.30, 0.70),
    uncertain_band_source: str = "recommended",
) -> dict[str, Any]:
    """Derive block (1%-prior precision >= target on val) and allow (99% recall on val) thresholds."""
    y = np.asarray(y_val, dtype=np.int64)
    p = np.clip(np.asarray(p_val, dtype=np.float64), 0.0, 1.0)
    w_prior = compute_prior_weights(y, target_positive_prior=realistic_prior)

    prec, rec, thrs = precision_recall_curve(y, p, sample_weight=w_prior)
    block_thr: float | None = None
    if len(thrs) > 0:
        prec_head = prec[:-1]
        rec_head = rec[:-1]
        # Suffix minimum ensures precision stays >= target for all scores >= threshold
        suffix_min_prec = np.minimum.accumulate(prec_head[::-1])[::-1]
        valid = np.where((rec_head > 0.0) & (suffix_min_prec >= target_block_precision_1pct))[0]
        if len(valid) > 0:
            block_thr = float(thrs[int(valid[0])])

    if block_thr is None:
        op_fallback = recall_precision_at_fpr(y, p, 0.005)
        block_thr = float(op_fallback["threshold"])
    block_thr = min(max(block_thr, 0.50), 0.999)

    pos_probs = np.sort(p[y == 1])
    if len(pos_probs) > 0:
        quantile_idx = max(
            0, min(len(pos_probs) - 1, int(np.floor((1.0 - target_allow_recall) * len(pos_probs))))
        )
        allow_thr = float(pos_probs[quantile_idx])
    else:
        allow_thr = 0.15
    allow_thr = max(0.01, min(allow_thr, block_thr - 0.05))

    arch_band = [round(float(arch_uncertain_band[0]), 6), round(float(arch_uncertain_band[1]), 6)]
    rec_band = [round(allow_thr, 6), round(block_thr, 6)]
    active_band = rec_band if uncertain_band_source == "recommended" else arch_band

    return {
        "architecture_default_uncertain_band": arch_band,
        "recommended_uncertain_band": rec_band,
        "active_uncertain_band": active_band,
        "uncertain_band_source": uncertain_band_source,
        "block_threshold": round(block_thr, 6),
        "allow_threshold": round(allow_thr, 6),
        "block_derivation": f"lowest_val_threshold_precision_1pct_ge_{target_block_precision_1pct:.2f}",
        "target_block_precision_1pct": target_block_precision_1pct,
        "realistic_prior": realistic_prior,
        "target_allow_recall": target_allow_recall,
    }


def evaluate_operating_point(
    y_true: np.ndarray,
    p_prob: np.ndarray,
    *,
    allow_threshold: float,
    block_threshold: float,
    realistic_prior: float = 0.01,
    arch_band: tuple[float, float] = (0.30, 0.70),
) -> dict[str, Any]:
    """Report TPR, FPR, raw precision, 1%-prior precision, and uncertain-band shares at thresholds."""
    y = np.asarray(y_true, dtype=np.int64)
    p = np.clip(np.asarray(p_prob, dtype=np.float64), 0.0, 1.0)
    w = compute_prior_weights(y, target_positive_prior=realistic_prior)

    def _stats_at(thr: float) -> dict[str, float | int]:
        pred = p >= thr
        pos = y == 1
        neg = y == 0
        tp = int((pred & pos).sum())
        fp = int((pred & neg).sum())
        fn = int((~pred & pos).sum())
        tn = int((~pred & neg).sum())

        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        prec_raw = tp / (tp + fp) if (tp + fp) > 0 else 0.0

        w_tp = float(w[pred & pos].sum())
        w_fp = float(w[pred & neg].sum())
        prec_prior = w_tp / (w_tp + w_fp) if (w_tp + w_fp) > 0 else 0.0
        return {
            "threshold": round(float(thr), 6),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "tpr": round(float(tpr), 6),
            "fpr": round(float(fpr), 6),
            "precision_raw": round(float(prec_raw), 6),
            "precision_1pct_prior": round(float(prec_prior), 6),
        }

    return {
        "rows": int(len(y)),
        "malicious": int((y == 1).sum()),
        "benign": int((y == 0).sum()),
        "at_block": _stats_at(block_threshold),
        "at_allow": _stats_at(allow_threshold),
        "uncertain_share_allow_block": round(
            float(((p >= allow_threshold) & (p < block_threshold)).mean()), 6
        ),
        "uncertain_share_arch_030_070": round(
            float(((p >= arch_band[0]) & (p <= arch_band[1])).mean()), 6
        ),
    }


def _recall_at_fpr_fast(y: np.ndarray, p: np.ndarray, target_fpr: float) -> float:
    fpr, tpr, thresholds = roc_curve(y, p)
    valid = np.where(fpr <= target_fpr)[0]
    idx = int(valid[-1]) if len(valid) else 0
    thr = float(thresholds[idx]) if idx < len(thresholds) else 1.0
    if not np.isfinite(thr):
        return 0.0
    pos = int((y == 1).sum())
    return float(((p >= thr) & (y == 1)).sum() / pos) if pos > 0 else 0.0


def domain_bootstrap_ci(
    y_true: np.ndarray,
    probs_by_model: dict[str, np.ndarray],
    registered_domains: Any,
    *,
    n_boot: int = 1000,
    seed: int = 42,
    baseline_name: str = "baseline_logreg",
    full_name: str = "lightgbm_calibrated",
) -> dict[str, Any]:
    """Compute paired domain-level bootstrap 95% CIs across registered domains."""
    y = np.asarray(y_true, dtype=np.int64)
    dom_series = np.asarray([str(d) for d in registered_domains])
    _, dom_codes = np.unique(dom_series, return_inverse=True)
    n_domains = int(dom_codes.max()) + 1 if len(dom_codes) else 0
    domain_groups = [np.flatnonzero(dom_codes == d) for d in range(n_domains)]

    cleaned_probs = {
        name: np.clip(np.asarray(arr, dtype=np.float64), 0.0, 1.0)
        for name, arr in probs_by_model.items()
    }
    collected: dict[str, dict[str, list[float]]] = {
        name: {"pr_auc": [], "recall_0_1pct_fpr": [], "recall_1_0pct_fpr": []}
        for name in cleaned_probs
    }
    deltas_01: list[float] = []

    rng = np.random.default_rng(seed)
    attempts = 0
    max_attempts = max(n_boot * 3, n_boot + 20)
    while len(deltas_01) < n_boot and attempts < max_attempts:
        attempts += 1
        chosen = rng.integers(0, n_domains, size=n_domains)
        idx = np.concatenate([domain_groups[int(d)] for d in chosen])
        y_b = y[idx]
        if int((y_b == 1).sum()) == 0 or int((y_b == 0).sum()) == 0:
            continue
        for name, p_all in cleaned_probs.items():
            p_b = p_all[idx]
            collected[name]["pr_auc"].append(float(average_precision_score(y_b, p_b)))
            collected[name]["recall_0_1pct_fpr"].append(_recall_at_fpr_fast(y_b, p_b, 0.001))
            collected[name]["recall_1_0pct_fpr"].append(_recall_at_fpr_fast(y_b, p_b, 0.010))
        if baseline_name in collected and full_name in collected:
            deltas_01.append(
                collected[full_name]["recall_0_1pct_fpr"][-1]
                - collected[baseline_name]["recall_0_1pct_fpr"][-1]
            )
        else:
            deltas_01.append(0.0)

    def _ci_summary(vals: list[float]) -> dict[str, float]:
        arr = np.asarray(vals, dtype=np.float64)
        return {
            "mean": round(float(np.mean(arr)), 6),
            "ci_low": round(float(np.percentile(arr, 2.5)), 6),
            "ci_high": round(float(np.percentile(arr, 97.5)), 6),
        }

    models_out = {
        name: {metric: _ci_summary(vals) for metric, vals in m_dict.items()}
        for name, m_dict in collected.items()
    }
    delta_arr = np.asarray(deltas_01, dtype=np.float64)
    diff_low = float(np.percentile(delta_arr, 2.5))
    diff_high = float(np.percentile(delta_arr, 97.5))
    p_le_zero = float((delta_arr <= 0.0).mean())
    p_ge_zero = float((delta_arr >= 0.0).mean())
    two_sided_p = min(1.0, 2.0 * min(p_le_zero, p_ge_zero))

    return {
        "iterations": int(len(delta_arr)),
        "unique_domains_resampled": n_domains,
        "models": models_out,
        "comparison_full_vs_baseline_at_0_1pct_fpr": {
            "mean_diff": round(float(np.mean(delta_arr)), 6),
            "ci_low": round(diff_low, 6),
            "ci_high": round(diff_high, 6),
            "p_value_two_sided": round(two_sided_p, 6),
            "full_significantly_better_95pct": bool(diff_low > 0.0),
        },
    }
