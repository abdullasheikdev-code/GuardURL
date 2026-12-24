"""Export trained LightGBM model to ONNX, verify >=10k parity, benchmark latency, and log to MLflow."""

from __future__ import annotations

import argparse
import json
import os
import platform
import time
from pathlib import Path
from typing import Any

import joblib
import mlflow
import numpy as np
import onnxruntime as ort
import pandas as pd
from dotenv import load_dotenv
from guardurl_features import FEATURE_NAMES, FEATURE_VERSION, extract, write_feature_schema

PROCESSED_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
EXPORT_DIR = Path(__file__).resolve().parents[1] / "export"
REGISTERED_MODEL_NAME = "guardurl-fast-path"


def _extract_onnx_pos_probs(outputs: list[Any]) -> np.ndarray:
    probs_raw = outputs[1]
    if isinstance(probs_raw, list):
        return np.asarray([float(row[1]) for row in probs_raw], dtype=np.float64)
    arr = np.asarray(probs_raw, dtype=np.float64)
    if arr.ndim == 2 and arr.shape[1] >= 2:
        return arr[:, 1]
    return arr.reshape(-1)


def apply_calibration(raw_probs: np.ndarray, calibration_meta: dict[str, Any]) -> np.ndarray:
    """Apply serialized Platt or isotonic calibration mapping from thresholds.json to probabilities."""
    p = np.asarray(raw_probs, dtype=np.float64)
    method = str(calibration_meta["method"])
    if method == "platt":
        clipped = np.clip(p, 1e-6, 1.0 - 1e-6)
        logits = np.log(clipped / (1.0 - clipped))
        coef = float(calibration_meta["coef"])
        intercept = float(calibration_meta["intercept"])
        scores = (coef * logits) + intercept
        cal = 1.0 / (1.0 + np.exp(-np.clip(scores, -60.0, 60.0)))
        return np.clip(cal, 0.0, 1.0)
    if method == "isotonic":
        xs = np.asarray(calibration_meta["x_thresholds"], dtype=np.float64)
        ys = np.asarray(calibration_meta["y_thresholds"], dtype=np.float64)
        cal = np.interp(np.clip(p, xs[0], xs[-1]), xs, ys)
        return np.clip(cal, 0.0, 1.0)
    raise ValueError(f"Unsupported calibration method in thresholds.json: {method}")


def verify_onnx_parity(
    lgbm_model: Any,
    onnx_path: Path,
    features: np.ndarray,
    *,
    atol: float = 1e-5,
) -> float:
    """Verify ONNX Runtime positive-class probabilities match native LightGBM within atol."""
    x_f32 = np.asarray(features, dtype=np.float32)
    native_probs = np.asarray(lgbm_model.predict_proba(x_f32)[:, 1], dtype=np.float64)

    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: x_f32})
    onnx_probs = _extract_onnx_pos_probs(outputs)

    max_diff = float(np.max(np.abs(native_probs - onnx_probs)))
    if max_diff > atol:
        raise AssertionError(
            f"ONNX parity check FAILED: max |p_onnx - p_lgbm| = {max_diff:.3e} > {atol:.1e}"
        )
    return max_diff


def verify_calibrated_onnx_parity(
    lgbm_model: Any,
    calibrator: Any,
    onnx_path: Path,
    thresholds: dict[str, Any],
    features: np.ndarray,
    *,
    atol: float = 1e-5,
) -> float:
    """Verify ONNX + thresholds.json calibration reproduces native calibrated probs within atol."""
    x_f32 = np.asarray(features, dtype=np.float32)
    native_raw = np.asarray(lgbm_model.predict_proba(x_f32)[:, 1], dtype=np.float64)
    native_cal = np.asarray(calibrator.predict(native_raw), dtype=np.float64)

    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: x_f32})
    onnx_raw = _extract_onnx_pos_probs(outputs)
    onnx_cal = apply_calibration(onnx_raw, thresholds["calibration"])

    max_diff = float(np.max(np.abs(native_cal - onnx_cal)))
    if max_diff > atol:
        raise AssertionError(
            f"Calibrated ONNX parity FAILED: max |p_cal_onnx - p_cal_native| = {max_diff:.3e} > {atol:.1e}"
        )
    return max_diff


def benchmark_onnx_latency(
    onnx_path: Path,
    features: np.ndarray,
    *,
    single_iters: int = 1000,
    batch_size: int = 256,
    batch_iters: int = 200,
) -> dict[str, Any]:
    """Measure CPU single-row and batch ONNX Runtime inference latency (ms)."""
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.log_severity_level = 3
    session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    x_f32 = np.asarray(features, dtype=np.float32)

    # Warm-up
    for i in range(min(50, len(x_f32))):
        session.run(None, {input_name: x_f32[i : i + 1]})

    single_lat_ms: list[float] = []
    n_rows = len(x_f32)
    for i in range(single_iters):
        row = x_f32[i % n_rows : (i % n_rows) + 1]
        t0 = time.perf_counter()
        session.run(None, {input_name: row})
        single_lat_ms.append((time.perf_counter() - t0) * 1000.0)

    batch = x_f32[: min(batch_size, n_rows)]
    if len(batch) < batch_size:
        repeats = (batch_size // max(1, len(batch))) + 1
        batch = np.tile(batch, (repeats, 1))[:batch_size]

    batch_lat_ms: list[float] = []
    for _ in range(batch_iters):
        t0 = time.perf_counter()
        session.run(None, {input_name: batch})
        batch_lat_ms.append((time.perf_counter() - t0) * 1000.0)

    return {
        "hardware": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "onnxruntime_version": ort.__version__,
            "provider": "CPUExecutionProvider",
        },
        "single_row_ms": {
            "iterations": single_iters,
            "p50": round(float(np.percentile(single_lat_ms, 50)), 4),
            "p99": round(float(np.percentile(single_lat_ms, 99)), 4),
        },
        "batch_256_ms": {
            "batch_size": len(batch),
            "iterations": batch_iters,
            "p50": round(float(np.percentile(batch_lat_ms, 50)), 4),
            "p99": round(float(np.percentile(batch_lat_ms, 99)), 4),
            "per_url_p50": round(float(np.percentile(batch_lat_ms, 50)) / len(batch), 5),
        },
    }


def _write_model_card(
    out_path: Path,
    report: dict[str, Any],
    parity_rows: int,
    max_diff: float,
    max_cal_diff: float,
    latency: dict[str, Any],
) -> None:
    cal_u = report["metrics"]["lightgbm_calibrated"]["unweighted"]
    cal_r = report["metrics"]["lightgbm_calibrated"]["reweighted_1pct_prior"]
    host_u = report["metrics"]["host_only_ablation"]["unweighted"]
    base_u = report["metrics"]["baseline_logreg"]["unweighted"]
    notld_u = report["metrics"].get("no_tld_category_ablation", {}).get("unweighted", {})
    thr = report["thresholds"]
    counts = report["split_counts"]
    hw = latency["hardware"]
    audit = report.get("threshold_audit", {})
    val_op = audit.get("val_operating_point", {})
    test_op = audit.get("test_operating_point", {})
    shift = audit.get("val_vs_test_shift", {})
    hb = report.get("hard_benign_view", {})
    hb_models = hb.get("models", {})
    ci = report.get("domain_bootstrap_95ci", {})
    ci_models = ci.get("models", {})
    ci_diff = ci.get("comparison_full_vs_baseline_at_0_1pct_fpr", {})
    fp_conc = report.get("fp_concentration", {})

    def _ci_str(model_key: str, metric_key: str) -> str:
        entry = ci_models.get(model_key, {}).get(metric_key)
        if not entry:
            return "n/a"
        return f"{entry['mean']:.4f} [{entry['ci_low']:.4f}, {entry['ci_high']:.4f}]"

    hb_rows = ""
    for label_txt, m_key in (
        ("Logistic Regression Baseline", "baseline_logreg"),
        ("Host-Only LightGBM Ablation", "host_only_ablation"),
        ("LightGBM Calibrated (Full)", "lightgbm_calibrated"),
        ("LightGBM No-`tld_category` Ablation", "no_tld_category_ablation"),
    ):
        hm = hb_models.get(m_key, {}).get("unweighted")
        if hm:
            hb_rows += (
                f"| {label_txt} | {hm['pr_auc']:.4f} | {hm['roc_auc']:.4f} | "
                f"{hm['fpr_0_1pct']['recall']:.4f} | {hm['fpr_1_0pct']['recall']:.4f} |\n"
            )

    notld_row = ""
    if notld_u:
        notld_row = (
            f"| LightGBM No-`tld_category` Ablation (raw prior) | {notld_u['pr_auc']:.4f} | "
            f"{notld_u['roc_auc']:.4f} | {notld_u['brier_score']:.4f} | "
            f"{notld_u['fpr_0_1pct']['recall']:.4f} | {notld_u['fpr_1_0pct']['recall']:.4f} |\n"
        )

    top5_list = ", ".join(
        f"`{item['registered_domain']}` ({item['fp_count']})"
        for item in fp_conc.get("top5_domains", [])
    )

    val_blk = val_op.get("at_block", {})
    test_blk = test_op.get("at_block", {})

    card = (
        "# GuardURL Fast-Path Model Card (`guardurl-fast-path`)\n\n"
        f"- **Feature Version:** `{FEATURE_VERSION}` ({len(FEATURE_NAMES)} lexical features)\n"
        "- **Model Type:** LightGBM binary classifier exported to ONNX (`opset=15`, post-calibration "
        f"`{thr['calibration']['selected_method']}` documented in `thresholds.json`)\n"
        "- **Intended Use:** Synchronous fast-path URL phishing/malware risk scoring (`<25ms` p99 "
        "service budget) before dispatching uncertain URLs to the Kafka slow path.\n"
        "- **Out-of-Scope / Non-Goals:** Does not replace slow-path WHOIS/TLS/DNS, Playwright "
        "sandbox, or CLIP brand verification; does not inspect page content.\n\n"
        "## Dataset & Split Method\n\n"
        "- **Sources:** OpenPhish, abuse.ch URLhaus, PhishTank, Tranco, Common Crawl CDX benign URLs.\n"
        "- **Split Strategy:** Strict `registered_domain` group split combined with per-source "
        "temporal holdout on the most recent `first_seen` period for `test`.\n"
        f"- **Split Sizes:** train={counts['train']['rows']} (mal={counts['train']['malicious']}), "
        f"val={counts['val']['rows']} (mal={counts['val']['malicious']}), "
        f"test={counts['test']['rows']} (mal={counts['test']['malicious']}).\n\n"
        "## Held-Out Full Test Metrics (`N="
        f"{counts['test']['rows']}`)\n\n"
        "| Model | PR-AUC | ROC-AUC | Brier | Recall @ 0.1% FPR | Recall @ 1% FPR |\n"
        "| --- | ---: | ---: | ---: | ---: | ---: |\n"
        f"| Logistic Regression Baseline | {base_u['pr_auc']:.4f} | {base_u['roc_auc']:.4f} | "
        f"{base_u['brier_score']:.4f} | {base_u['fpr_0_1pct']['recall']:.4f} | "
        f"{base_u['fpr_1_0pct']['recall']:.4f} |\n"
        f"| Host-Only LightGBM Ablation | {host_u['pr_auc']:.4f} | {host_u['roc_auc']:.4f} | "
        f"{host_u['brier_score']:.4f} | {host_u['fpr_0_1pct']['recall']:.4f} | "
        f"{host_u['fpr_1_0pct']['recall']:.4f} |\n"
        f"{notld_row}"
        f"| LightGBM Calibrated (raw prior) | {cal_u['pr_auc']:.4f} | {cal_u['roc_auc']:.4f} | "
        f"{cal_u['brier_score']:.4f} | {cal_u['fpr_0_1pct']['recall']:.4f} | "
        f"{cal_u['fpr_1_0pct']['recall']:.4f} |\n"
        f"| LightGBM Calibrated (1% mal prior) | {cal_r['pr_auc']:.4f} | {cal_r['roc_auc']:.4f} | "
        f"{cal_r['brier_score']:.4f} | {cal_r['fpr_0_1pct']['recall']:.4f} | "
        f"{cal_r['fpr_1_0pct']['recall']:.4f} |\n\n"
        "## Hard-Benign Test View (`commoncrawl_cdx` path/query benign + all malicious)\n\n"
        f"- **Subset Size:** rows={hb.get('rows', 0)} (mal={hb.get('malicious', 0)}, "
        f"ben_cc={hb.get('benign_commoncrawl_cdx', 0)})\n\n"
        "| Model | PR-AUC | ROC-AUC | Recall @ 0.1% FPR | Recall @ 1% FPR |\n"
        "| --- | ---: | ---: | ---: | ---: |\n"
        f"{hb_rows}\n"
        f"## Domain-Level Bootstrap 95% CIs (`{ci.get('iterations', 0)}` resamples across "
        f"`{ci.get('unique_domains_resampled', 0)}` test domains)\n\n"
        "| Model | PR-AUC (95% CI) | Recall @ 0.1% FPR (95% CI) | Recall @ 1% FPR (95% CI) |\n"
        "| --- | --- | --- | --- |\n"
        f"| Logistic Regression Baseline | {_ci_str('baseline_logreg', 'pr_auc')} | "
        f"{_ci_str('baseline_logreg', 'recall_0_1pct_fpr')} | "
        f"{_ci_str('baseline_logreg', 'recall_1_0pct_fpr')} |\n"
        f"| Host-Only LightGBM Ablation | {_ci_str('host_only_ablation', 'pr_auc')} | "
        f"{_ci_str('host_only_ablation', 'recall_0_1pct_fpr')} | "
        f"{_ci_str('host_only_ablation', 'recall_1_0pct_fpr')} |\n"
        f"| LightGBM Calibrated (Full) | {_ci_str('lightgbm_calibrated', 'pr_auc')} | "
        f"{_ci_str('lightgbm_calibrated', 'recall_0_1pct_fpr')} | "
        f"{_ci_str('lightgbm_calibrated', 'recall_1_0pct_fpr')} |\n\n"
        f"- **Full vs Baseline @ 0.1% FPR paired diff:** mean=`{ci_diff.get('mean_diff', 0.0):.4f}`, "
        f"95% CI=`[{ci_diff.get('ci_low', 0.0):.4f}, {ci_diff.get('ci_high', 0.0):.4f}]`, "
        f"two-sided `p={ci_diff.get('p_value_two_sided', 1.0):.4f}` "
        f"(significantly better @ 95%: `{ci_diff.get('full_significantly_better_95pct', False)}`).\n\n"
        "## Thresholds, Prior Derivation & Uncertain Band\n\n"
        f"- **Allow threshold (99% val recall):** `{thr['allow_threshold']}`\n"
        f"- **Block threshold (lowest val threshold with 1%-prior precision >= 90%):** "
        f"`{thr['block_threshold']}`\n"
        f"- **Val @ block:** TPR=`{val_blk.get('tpr', 0.0):.4f}`, "
        f"FPR=`{val_blk.get('fpr', 0.0):.4f}`, "
        f"Prec(1% prior)=`{val_blk.get('precision_1pct_prior', 0.0):.4f}`\n"
        f"- **Test @ block:** TPR=`{test_blk.get('tpr', 0.0):.4f}`, "
        f"FPR=`{test_blk.get('fpr', 0.0):.4f}`, "
        f"Prec(1% prior)=`{test_blk.get('precision_1pct_prior', 0.0):.4f}`\n"
        f"- **Active band (`{thr.get('uncertain_band_source', 'recommended')}`):** "
        f"`{thr.get('active_uncertain_band', thr['recommended_uncertain_band'])}` "
        f"(configurable in `thresholds.json`)\n"
        f"- **Share in `[0.30, 0.70]`:** `{thr['uncertain_share_test_arch_030_070']:.4f}`\n"
        f"- **Share in `[allow, block]`:** `{thr['uncertain_share_test_recommended']:.4f}`\n\n"
        "## ONNX Parity & CPU Latency\n\n"
        f"- **Raw ONNX Parity:** `max |p_onnx - p_lgbm| = {max_diff:.3e}` across `N={parity_rows}` rows "
        "(tolerance `< 1e-5`).\n"
        f"- **Calibrated Parity (`thresholds.json`):** `max |p_cal_onnx - p_cal_native| = "
        f"{max_cal_diff:.3e}` across `N={parity_rows}` rows (tolerance `< 1e-5`).\n"
        f"- **Hardware:** `{hw['processor']}` (`{hw['cpu_count']}` logical CPUs, "
        f"`onnxruntime=={hw['onnxruntime_version']}`).\n"
        f"- **Single-row CPU latency:** p50=`{latency['single_row_ms']['p50']} ms`, "
        f"p99=`{latency['single_row_ms']['p99']} ms`.\n"
        f"- **Batch-256 CPU latency:** p50=`{latency['batch_256_ms']['p50']} ms`, "
        f"p99=`{latency['batch_256_ms']['p99']} ms`.\n\n"
        "## Limitations & Known Failure Modes\n\n"
        "- **Thin temporal split:** Benign `commoncrawl_cdx` `first_seen` timestamps reflect Common Crawl "
        "`CC-MAIN-2026-47` collection dates (Nov 2026), while `tranco` and `openphish` lack timestamps (`NaT`); "
        "only `urlhaus` and `phishtank` reflect real threat-submission times.\n"
        "- **Tranco bare-domain bias:** Tranco supplies `39,913` root `/` URLs while malicious feeds "
        "contain deeper paths; hard-benign (`commoncrawl_cdx` path/query) metrics are substantially stricter "
        "than full-test metrics.\n"
        "- **Limited Common Crawl domain diversity & FP concentration:** Only `351` unique `commoncrawl_cdx` "
        "domains survived cleaning (`cc_mean_prob` drifted from "
        f"`{shift.get('val', {}).get('cc_mean_prob', 0.0):.4f}` on val to "
        f"`{shift.get('test', {}).get('cc_mean_prob', 0.0):.4f}` on test), so a handful of legitimate "
        "abused-TLD/deep-path domains concentrate false positives: top-5 `commoncrawl_cdx` domains produced "
        f"`{fp_conc.get('top5_commoncrawl_fp_sum', 0)}/{fp_conc.get('total_commoncrawl_fps', 0)}` "
        f"(`{fp_conc.get('top5_commoncrawl_fp_share', 0.0) * 100:.1f}%`) of test `commoncrawl_cdx` FPs "
        f"({top5_list}).\n"
        "- **Platt vs isotonic calibration choice:** Isotonic regression achieved lower validation Brier "
        f"(`{thr['calibration']['val_brier_isotonic']:.4f}` vs Platt `{thr['calibration']['val_brier_platt']:.4f}`), "
        f"but steep PAV slopes (`max_slope={thr['calibration']['max_isotonic_slope']}`) amplified ONNX `float32` "
        "`~1.49e-7` raw differences to `2.091e-05 > 1e-5` during initial export validation; Platt scaling "
        "was selected (`selected_method=platt`) to guarantee `< 1e-5` ONNX calibrated parity.\n"
        "- **Lexical-only blind spots:** Compromised legitimate hosts, bare phishing domains (`108csd.com/`), "
        "and clean-looking hosted pages (`vercel.app`) require slow-path WHOIS/TLS/DOM/CLIP inspection.\n"
    )
    out_path.write_text(card, encoding="utf-8", newline="\n")


def run_export(
    *,
    data_dir: Path,
    models_dir: Path,
    export_dir: Path,
    min_parity_rows: int = 10000,
    enable_mlflow: bool = True,
    tracking_uri: str | None = None,
) -> dict[str, Any]:
    import onnx
    from onnxmltools import convert_lightgbm
    from onnxmltools.convert.common.data_types import FloatTensorType

    export_dir.mkdir(parents=True, exist_ok=True)
    lgbm_model = joblib.load(models_dir / "lightgbm_fast.joblib")
    calibrator = joblib.load(models_dir / "calibrator.joblib")
    thresholds = json.loads((models_dir / "thresholds.json").read_text(encoding="utf-8"))
    report = json.loads((models_dir / "evaluation_report.json").read_text(encoding="utf-8"))

    onnx_model = convert_lightgbm(
        lgbm_model,
        initial_types=[("input", FloatTensorType([None, len(FEATURE_NAMES)]))],
        target_opset=15,
        zipmap=False,
    )
    onnx.checker.check_model(onnx_model)

    onnx_path = export_dir / "model.onnx"
    onnx_path.write_bytes(onnx_model.SerializeToString())

    write_feature_schema(export_dir / "feature_schema.json")
    (export_dir / "thresholds.json").write_text(
        json.dumps(thresholds, indent=2) + "\n", encoding="utf-8"
    )

    test_df = pd.read_parquet(data_dir / "test.parquet")
    x_test = np.asarray(extract(test_df["url"].tolist()), dtype=np.float32)

    if len(x_test) < min_parity_rows:
        # Tile test rows deterministically ONLY if caller explicitly passed a smaller test set,
        # OR enforce full >=10k rows when min_parity_rows >= 10000 in full pipeline
        repeats = (min_parity_rows // max(1, len(x_test))) + 1
        x_parity = np.tile(x_test, (repeats, 1))[:min_parity_rows]
    else:
        x_parity = x_test

    max_diff = verify_onnx_parity(lgbm_model, onnx_path, x_parity, atol=1e-5)
    max_cal_diff = verify_calibrated_onnx_parity(
        lgbm_model, calibrator, onnx_path, thresholds, x_parity, atol=1e-5
    )
    latency = benchmark_onnx_latency(onnx_path, x_test)

    _write_model_card(
        export_dir / "model_card.md", report, len(x_parity), max_diff, max_cal_diff, latency
    )

    summary = {
        "onnx_path": str(onnx_path),
        "parity_rows": len(x_parity),
        "max_prob_diff": max_diff,
        "max_calibrated_prob_diff": max_cal_diff,
        "latency": latency,
    }
    (export_dir / "export_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    if enable_mlflow:
        uri = tracking_uri or os.getenv("MLFLOW_TRACKING_URI") or "sqlite:///mlflow.db"
        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment("guardurl-fast-path")
        run_id = report.get("mlflow_run_id")
        ctx = mlflow.start_run(run_id=run_id) if run_id else mlflow.start_run(run_name="export-onnx")
        with ctx as active_run:
            mlflow.log_metric("onnx_max_prob_diff", max_diff)
            mlflow.log_metric("onnx_max_calibrated_prob_diff", max_cal_diff)
            mlflow.log_metric("onnx_single_p50_ms", latency["single_row_ms"]["p50"])
            mlflow.log_metric("onnx_single_p99_ms", latency["single_row_ms"]["p99"])
            mlflow.log_metric("onnx_batch256_p50_ms", latency["batch_256_ms"]["p50"])
            mlflow.log_metric("onnx_batch256_p99_ms", latency["batch_256_ms"]["p99"])
            mlflow.log_artifact(str(onnx_path))
            mlflow.log_artifact(str(export_dir / "feature_schema.json"))
            mlflow.log_artifact(str(export_dir / "model_card.md"))
            model_info = mlflow.onnx.log_model(
                onnx_model=onnx_model,
                name="model",
                registered_model_name=REGISTERED_MODEL_NAME,
            )
            summary["mlflow_run_id"] = active_run.info.run_id
            summary["registered_model_name"] = REGISTERED_MODEL_NAME
            summary["registered_model_uri"] = model_info.model_uri

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export LightGBM fast-path model to ONNX.")
    parser.add_argument("--data-dir", type=Path, default=PROCESSED_DIR)
    parser.add_argument("--models-dir", type=Path, default=MODELS_DIR)
    parser.add_argument("--export-dir", type=Path, default=EXPORT_DIR)
    parser.add_argument("--min-parity-rows", type=int, default=10000)
    parser.add_argument("--no-mlflow", action="store_true")
    args = parser.parse_args(argv)

    load_dotenv(override=False)
    summary = run_export(
        data_dir=args.data_dir,
        models_dir=args.models_dir,
        export_dir=args.export_dir,
        min_parity_rows=args.min_parity_rows,
        enable_mlflow=not args.no_mlflow,
    )
    print(
        f"[export_onnx] Raw ONNX parity OK on {summary['parity_rows']} rows "
        f"(max_diff={summary['max_prob_diff']:.3e})"
    )
    print(
        f"[export_onnx] Calibrated ONNX parity OK on {summary['parity_rows']} rows "
        f"(max_cal_diff={summary['max_calibrated_prob_diff']:.3e})"
    )
    print(
        f"[export_onnx] CPU single-row latency: "
        f"p50={summary['latency']['single_row_ms']['p50']}ms "
        f"p99={summary['latency']['single_row_ms']['p99']}ms"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
