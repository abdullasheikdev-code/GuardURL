"""Independent validation calibration & operating-point audit (never touches test split)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

from guardurl_features import extract
from ml.export.export_onnx import _extract_onnx_pos_probs, apply_calibration

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_PROCESSED_DIR = ROOT_DIR / "ml" / "data" / "processed"
EXPORT_DIR = ROOT_DIR / "ml" / "export"


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """Compute binned Expected Calibration Error (ECE)."""
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = max(1, len(y_true))
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (y_prob >= lo) & (y_prob <= hi if i == n_bins - 1 else y_prob < hi)
        if not np.any(mask):
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(y_prob[mask]))
        ece += (int(np.sum(mask)) / n) * abs(acc - conf)
    return round(float(ece), 6)


def run_validation_calibration_audit(
    *,
    val_path: Path | None = None,
    onnx_path: Path | None = None,
    thresholds_path: Path | None = None,
    operating_points: tuple[float, ...] = (0.021196, 0.30, 0.40, 0.50, 0.65, 0.80, 0.947086),
) -> dict[str, Any]:
    """Audit probability calibration & threshold trade-offs strictly on validation data."""
    import pandas as pd

    vp = val_path or (DATA_PROCESSED_DIR / "val.parquet")
    op = onnx_path or (EXPORT_DIR / "model.onnx")
    tp = thresholds_path or (EXPORT_DIR / "thresholds.json")
    if not vp.exists() or not op.exists() or not tp.exists():
        raise FileNotFoundError("Missing validation parquet, ONNX model, or thresholds.json")

    df_val = pd.read_parquet(vp)
    thr_cfg = json.loads(tp.read_text(encoding="utf-8"))
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.log_severity_level = 3
    sess = ort.InferenceSession(str(op), sess_options=opts, providers=["CPUExecutionProvider"])
    inp = sess.get_inputs()[0].name

    x = np.asarray(extract(df_val["url"].astype(str).tolist()), dtype=np.float32)
    raw = _extract_onnx_pos_probs(sess.run(None, {inp: x}))
    cal = apply_calibration(raw, thr_cfg["calibration"])
    y = df_val["label"].to_numpy(dtype=int)

    sweep: list[dict[str, Any]] = []
    for thr in operating_points:
        pred = cal >= thr
        tp_c = int(np.sum(pred & (y == 1)))
        fp_c = int(np.sum(pred & (y == 0)))
        tn_c = int(np.sum((~pred) & (y == 0)))
        fn_c = int(np.sum((~pred) & (y == 1)))
        fpr = round(fp_c / max(1, fp_c + tn_c), 5)
        rec = round(tp_c / max(1, tp_c + fn_c), 5)
        prec = round(tp_c / max(1, tp_c + fp_c), 5)
        sweep.append(
            {
                "threshold": round(float(thr), 6),
                "precision": prec,
                "recall": rec,
                "fpr": fpr,
                "tp": tp_c,
                "fp": fp_c,
                "tn": tn_c,
                "fn": fn_c,
            }
        )

    return {
        "split": "val.parquet",
        "rows": int(len(df_val)),
        "roc_auc": round(float(roc_auc_score(y, cal)), 6),
        "pr_auc": round(float(average_precision_score(y, cal)), 6),
        "brier_raw": round(float(brier_score_loss(y, raw)), 6),
        "brier_calibrated": round(float(brier_score_loss(y, cal)), 6),
        "ece_raw": expected_calibration_error(y, raw),
        "ece_calibrated": expected_calibration_error(y, cal),
        "operating_points": sweep,
    }
