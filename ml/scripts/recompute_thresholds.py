
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.metrics import precision_recall_curve, roc_curve, confusion_matrix
from guardurl_features import extract

# Paths
ROOT_DIR = Path("C:/Users/sheik/Downloads/GuardURL")
ML_DIR = ROOT_DIR / "ml"
DATA_DIR = ML_DIR / "data" / "processed"
MODELS_DIR = ML_DIR / "models"

def compute_prior_weights(y_true, target_positive_prior=0.01):
    y = np.asarray(y_true, dtype=np.int64)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return np.ones(len(y), dtype=np.float64)
    w_pos = (target_positive_prior * len(y)) / n_pos
    w_neg = ((1.0 - target_positive_prior) * len(y)) / n_neg
    return np.where(y == 1, w_pos, w_neg).astype(np.float64)

def get_metrics(y_true, y_prob, threshold, weights=None):
    preds = (y_prob >= threshold).astype(np.int64)
    if weights is None:
        weights = np.ones(len(y_true))
    
    tp = np.sum(weights[(y_true == 1) & (preds == 1)])
    fp = np.sum(weights[(y_true == 0) & (preds == 1)])
    fn = np.sum(weights[(y_true == 1) & (preds == 0)])
    tn = np.sum(weights[(y_true == 0) & (preds == 0)])
    
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    return tpr, fpr, precision

def main():
    # Load data
    val_df = pd.read_parquet(DATA_DIR / "val.parquet")
    test_df = pd.read_parquet(DATA_DIR / "test.parquet")
    
    # Load model and calibrator
    model = joblib.load(MODELS_DIR / "lightgbm_fast.joblib")
    calibrator = joblib.load(MODELS_DIR / "calibrator.joblib")
    
    # Extract features and predict
    x_val = np.asarray(extract(val_df["url"].tolist()), dtype=np.float32)
    y_val = val_df["label"].to_numpy()
    p_val_raw = model.predict_proba(x_val)[:, 1]
    p_val = calibrator.predict(p_val_raw)
    
    x_test = np.asarray(extract(test_df["url"].tolist()), dtype=np.float32)
    y_test = test_df["label"].to_numpy()
    p_test_raw = model.predict_proba(x_test)[:, 1]
    p_test = calibrator.predict(p_test_raw)
    
    # 1. Investigate Discrepancy
    print("--- Discrepancy Investigation ---")
    with open(MODELS_DIR / "thresholds.json", "r") as f:
        old_thresholds = json.load(f)
    block_thr = old_thresholds["block_threshold"]
    
    for name, df, p, y in [("Val", val_df, p_val, y_val), ("Test", test_df, p_test, y_test)]:
        print(f"\n{name} set (threshold={block_thr}):")

    # 2. Re-derive thresholds on val using 1% malicious prior
    print("\n--- Threshold Re-derivation (1% Prior) ---")
    weights_val = compute_prior_weights(y_val, target_positive_prior=0.01)
    
    # Block threshold: lowest threshold with precision >= 90% at 1% prior
    precisions, recalls, thresholds = precision_recall_curve(y_val, p_val, sample_weight=weights_val)
    
    valid_idx = np.where(precisions >= 0.90)[0]
    if len(valid_idx) > 0:
        idx = valid_idx[0]
        new_block_thr = float(thresholds[idx]) if idx < len(thresholds) else 1.0
    else:
        new_block_thr = 0.99
        
    pos_probs = np.sort(p_val[y_val == 1])
    target_recall = 0.99
    idx_allow = max(0, int(np.floor((1.0 - target_recall) * len(pos_probs))))
    new_allow_thr = float(pos_probs[idx_allow])
    
    print(f"New Block Threshold (Precision >= 90% @ 1% prior): {new_block_thr:.6f}")
    print(f"New Allow Threshold (Recall >= 99%): {new_allow_thr:.6f}")
    
    # 3. Report metrics
    weights_test = compute_prior_weights(y_test, target_positive_prior=0.01)
    
    for name, y, p, w in [("Val", y_val, p_val, weights_val), ("Test", y_test, p_test, weights_test)]:
        print(f"\nMetrics for {name} (1% prior):")
        # At Block
        tpr, fpr, prec = get_metrics(y, p, new_block_thr, weights=w)
        print(f"  At Block ({new_block_thr:.6f}): TPR={tpr:.4f}, FPR={fpr:.4f}, Precision={prec:.4f}")
        # At Allow
        tpr, fpr, prec = get_metrics(y, p, new_allow_thr, weights=w)
        print(f"  At Allow ({new_allow_thr:.6f}): TPR={tpr:.4f}, FPR={fpr:.4f}, Precision={prec:.4f}")

    # 4. Share of traffic
    band_low, band_high = 0.30, 0.70
    in_rec_band = np.mean((p_test >= new_allow_thr) & (p_test < new_block_thr))
    in_arch_band = np.mean((p_test >= band_low) & (p_test <= band_high))
    print(f"\nShare of test traffic in [allow, block]: {in_rec_band:.4f}")
    print(f"Share of test traffic in architecture band [{band_low}, {band_high}]: {in_arch_band:.4f}")

    # Update thresholds.json
    new_thresholds = old_thresholds.copy()
    new_thresholds["block_threshold"] = round(new_block_thr, 6)
    new_thresholds["allow_threshold"] = round(new_allow_thr, 6)
    new_thresholds["recommended_uncertain_band"] = [round(new_allow_thr, 6), round(new_block_thr, 6)]
    if "architecture_default_uncertain_band" not in new_thresholds:
        new_thresholds["architecture_default_uncertain_band"] = [0.30, 0.70]
    
    with open(MODELS_DIR / "thresholds_new.json", "w") as f:
        json.dump(new_thresholds, f, indent=2)

if __name__ == "__main__":
    main()

        for src in df["source"].unique():
            mask = df["source"] == src
            if not mask.any(): continue
            y_src = y[mask]
            p_src = p[mask]
            if (y_src == 0).any():
                fpr = np.mean(p_src[y_src == 0] >= block_thr)
                print(f"  {src} FPR: {fpr:.4f} (n={np.sum((y_src==0) & mask)})")
            if (y_src == 1).any():
                tpr = np.mean(p_src[y_src == 1] >= block_thr)
                print(f"  {src} TPR: {tpr:.4f} (n={np.sum((y_src==1) & mask)})")
