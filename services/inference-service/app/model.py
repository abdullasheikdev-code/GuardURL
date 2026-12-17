"""ONNX Runtime fast-path scoring engine with hot-reload and calibration."""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import numpy as np
import onnxruntime as ort
from guardurl_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    apply_domain_safeguard,
    extract,
    load_feature_schema,
)

FastVerdict = Literal["ALLOW", "UNCERTAIN_SLOW_PATH", "BLOCK"]
KafkaVerdict = Literal["BENIGN", "SUSPICIOUS", "PHISHING"]


@dataclass(frozen=True, slots=True)
class LoadedArtifacts:
    """Immutable snapshot of loaded model weights and calibrated thresholds."""

    session: ort.InferenceSession
    input_name: str
    feature_names: tuple[str, ...]
    feature_version: str
    calibration: dict[str, Any]
    allow_threshold: float
    block_threshold: float
    arch_uncertain_band: tuple[float, float]
    model_version: str | int
    loaded_at_epoch: float
    onnx_sha256: str = ""
    model_calibrated: bool = True


@dataclass(frozen=True, slots=True)
class InferenceScore:
    """Fast-path inference score and fine-grained compute timings."""

    raw_onnx_prob: float
    calibrated_prob: float
    allow_threshold: float
    block_threshold: float
    base_verdict: FastVerdict
    kafka_verdict: KafkaVerdict
    dispatch_slow_path: bool
    lexical_features: dict[str, float]
    feature_extract_ms: float
    onnx_ms: float
    trusted_root_domain: bool = False
    brand_risk_tier: str = "none"
    safeguard_note: str | None = None


def _extract_onnx_pos_prob(outputs: list[Any]) -> float:
    probs_raw = outputs[1]
    if isinstance(probs_raw, list):
        return float(probs_raw[0][1])
    arr = np.asarray(probs_raw, dtype=np.float64)
    if arr.ndim == 2 and arr.shape[1] >= 2:
        return float(arr[0, 1])
    return float(arr.reshape(-1)[0])


def _extract_onnx_pos_probs_batch(outputs: list[Any]) -> np.ndarray:
    probs_raw = outputs[1]
    if isinstance(probs_raw, list):
        return np.asarray([float(row[1]) for row in probs_raw], dtype=np.float64)
    arr = np.asarray(probs_raw, dtype=np.float64)
    if arr.ndim == 2 and arr.shape[1] >= 2:
        return arr[:, 1]
    return arr.reshape(-1)


def apply_calibration_scalar(raw_prob: float, calibration_meta: dict[str, Any]) -> float:
    """Apply serialized Platt or isotonic calibration mapping from thresholds.json."""
    method = str(calibration_meta["method"])
    if method == "platt":
        clipped = min(max(float(raw_prob), 1e-6), 1.0 - 1e-6)
        logit = math.log(clipped / (1.0 - clipped))
        coef = float(calibration_meta["coef"])
        intercept = float(calibration_meta["intercept"])
        score = min(max((coef * logit) + intercept, -60.0), 60.0)
        cal = 1.0 / (1.0 + math.exp(-score))
        return min(max(cal, 0.0), 1.0)
    if method == "isotonic":
        xs = np.asarray(calibration_meta["x_thresholds"], dtype=np.float64)
        ys = np.asarray(calibration_meta["y_thresholds"], dtype=np.float64)
        cal = float(np.interp(min(max(float(raw_prob), float(xs[0])), float(xs[-1])), xs, ys))
        return min(max(cal, 0.0), 1.0)
    raise ValueError(f"Unsupported calibration method in thresholds.json: {method}")


def classify_score(
    calibrated_prob: float, allow_threshold: float, block_threshold: float
) -> tuple[FastVerdict, KafkaVerdict, bool]:
    """Map calibrated probability against thresholds to verdict and slow-path dispatch flag."""
    if calibrated_prob >= block_threshold:
        return "BLOCK", "PHISHING", False
    if calibrated_prob <= allow_threshold:
        return "ALLOW", "BENIGN", False
    return "UNCERTAIN_SLOW_PATH", "SUSPICIOUS", True


class FastPathModelEngine:
    """Thread-safe wrapper around ONNX Runtime session and atomic artifact hot-reload."""

    def __init__(
        self,
        onnx_path: Path,
        thresholds_path: Path,
        export_summary_path: Path,
        default_band_source: Literal["recommended", "architecture"] = "recommended",
    ) -> None:
        self._onnx_path = onnx_path
        self._thresholds_path = thresholds_path
        self._export_summary_path = export_summary_path
        self._default_band_source = default_band_source
        self._artifacts: LoadedArtifacts | None = None

    @property
    def is_loaded(self) -> bool:
        return self._artifacts is not None

    @property
    def artifacts(self) -> LoadedArtifacts:
        if self._artifacts is None:
            raise RuntimeError("ONNX model artifacts have not been loaded yet")
        return self._artifacts

    def load_or_reload(self) -> LoadedArtifacts:
        """Load ONNX session + thresholds atomically and warm up extractor + CPU graph."""
        if not self._onnx_path.exists():
            raise FileNotFoundError(f"ONNX model not found at {self._onnx_path}")
        if not self._thresholds_path.exists():
            raise FileNotFoundError(f"Thresholds config not found at {self._thresholds_path}")

        onnx_sha256 = hashlib.sha256(self._onnx_path.read_bytes()).hexdigest()
        thresholds = json.loads(self._thresholds_path.read_text(encoding="utf-8"))
        feature_schema = load_feature_schema()
        schema_names = [
            item["name"] if isinstance(item, dict) else str(item)
            for item in feature_schema["features"]
        ]
        if schema_names != list(FEATURE_NAMES):
            raise RuntimeError("Feature schema order mismatch with guardurl_features package")
        if feature_schema.get("feature_version") != FEATURE_VERSION:
            raise RuntimeError("Feature schema version mismatch with guardurl_features package")

        model_version: str | int = FEATURE_VERSION
        if self._export_summary_path.exists():
            summary = json.loads(self._export_summary_path.read_text(encoding="utf-8"))
            expected_sha = summary.get("onnx_sha256")
            if expected_sha and expected_sha != onnx_sha256:
                raise RuntimeError("ONNX artifact SHA-256 checksum mismatch against export_summary.json")
            model_version = summary.get("mlflow_model_version") or FEATURE_VERSION

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3
        session = ort.InferenceSession(
            str(self._onnx_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        input_name = session.get_inputs()[0].name

        arch_band_raw = thresholds.get("architecture_default_uncertain_band", [0.30, 0.70])
        arch_band = (float(arch_band_raw[0]), float(arch_band_raw[1]))
        if self._default_band_source == "architecture":
            allow_thr, block_thr = arch_band
        else:
            allow_thr = float(thresholds["allow_threshold"])
            block_thr = float(thresholds["block_threshold"])

        cal_meta = dict(thresholds["calibration"])
        cal_method = str(cal_meta.get("method", ""))
        is_calibrated = cal_method in {"platt", "isotonic"} and (
            ("coef" in cal_meta and "intercept" in cal_meta)
            if cal_method == "platt"
            else ("x_thresholds" in cal_meta and "y_thresholds" in cal_meta)
        )

        # Pre-warm feature extractor (suffix list) and ONNX CPU execution graph
        warm_vec = np.asarray(extract(["https://guardurl.warmup.invalid/login"]), dtype=np.float32)
        if not np.all(np.isfinite(warm_vec)):
            raise RuntimeError("Non-finite values returned during feature extraction warmup")
        session.run(None, {input_name: warm_vec})

        loaded = LoadedArtifacts(
            session=session,
            input_name=input_name,
            feature_names=tuple(FEATURE_NAMES),
            feature_version=FEATURE_VERSION,
            calibration=cal_meta,
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            arch_uncertain_band=arch_band,
            model_version=model_version,
            loaded_at_epoch=time.time(),
            onnx_sha256=onnx_sha256,
            model_calibrated=is_calibrated,
        )
        self._artifacts = loaded
        return loaded

    def resolve_thresholds(
        self,
        *,
        band_source: Literal["recommended", "architecture", "custom"] | None = None,
        allow_override: float | None = None,
        block_override: float | None = None,
    ) -> tuple[float, float]:
        """Resolve effective allow/block thresholds for this request."""
        art = self.artifacts
        if band_source == "architecture":
            return art.arch_uncertain_band
        allow_thr = art.allow_threshold if allow_override is None else float(allow_override)
        block_thr = art.block_threshold if block_override is None else float(block_override)
        if allow_thr > block_thr:
            raise ValueError("allow_threshold must be less than or equal to block_threshold")
        return allow_thr, block_thr

    def score_single(
        self,
        raw_url: str,
        *,
        band_source: Literal["recommended", "architecture", "custom"] | None = None,
        allow_override: float | None = None,
        block_override: float | None = None,
        redirect_unwrapped: bool = False,
        wrapper_host: str | None = None,
    ) -> InferenceScore:
        """Extract 25 lexical features and run ONNX + calibration + domain safeguard for a single URL."""
        art = self.artifacts
        allow_thr, block_thr = self.resolve_thresholds(
            band_source=band_source,
            allow_override=allow_override,
            block_override=block_override,
        )

        t0 = time.perf_counter()
        feat_arr = np.asarray(extract([raw_url]), dtype=np.float32)
        t1 = time.perf_counter()
        outputs = art.session.run(None, {art.input_name: feat_arr})
        t2 = time.perf_counter()

        raw_prob = min(max(_extract_onnx_pos_prob(outputs), 0.0), 1.0)
        cal_prob = apply_calibration_scalar(raw_prob, art.calibration)
        cal_prob, signals, safeguard_note = apply_domain_safeguard(
            raw_url,
            calibrated_prob=cal_prob,
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            redirect_unwrapped=redirect_unwrapped,
            wrapper_host=wrapper_host,
        )
        base_verdict, kafka_verdict, dispatch = classify_score(cal_prob, allow_thr, block_thr)

        row_values = feat_arr[0].tolist()
        lexical_features = {
            name: round(float(val), 6)
            for name, val in zip(art.feature_names, row_values, strict=True)
        }
        return InferenceScore(
            raw_onnx_prob=round(raw_prob, 6),
            calibrated_prob=round(cal_prob, 6),
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            base_verdict=base_verdict,
            kafka_verdict=kafka_verdict,
            dispatch_slow_path=dispatch,
            lexical_features=lexical_features,
            feature_extract_ms=round((t1 - t0) * 1000.0, 4),
            onnx_ms=round((t2 - t1) * 1000.0, 4),
            trusted_root_domain=signals.trusted_root_https,
            brand_risk_tier=signals.brand_risk_tier,
            safeguard_note=safeguard_note,
        )

    def score_batch(
        self,
        raw_urls: list[str],
        *,
        band_source: Literal["recommended", "architecture", "custom"] | None = None,
        allow_override: float | None = None,
        block_override: float | None = None,
        redirect_flags: list[tuple[bool, str | None]] | None = None,
    ) -> tuple[list[InferenceScore], float, float]:
        """Vectorized batch feature extraction + single batched ONNX call + domain safeguard."""
        art = self.artifacts
        allow_thr, block_thr = self.resolve_thresholds(
            band_source=band_source,
            allow_override=allow_override,
            block_override=block_override,
        )
        t0 = time.perf_counter()
        feat_arr = np.asarray(extract(raw_urls), dtype=np.float32)
        t1 = time.perf_counter()
        outputs = art.session.run(None, {art.input_name: feat_arr})
        t2 = time.perf_counter()

        raw_probs = _extract_onnx_pos_probs_batch(outputs)
        feat_ms = round((t1 - t0) * 1000.0, 4)
        onnx_ms = round((t2 - t1) * 1000.0, 4)
        per_item_feat_ms = round(feat_ms / max(len(raw_urls), 1), 4)
        per_item_onnx_ms = round(onnx_ms / max(len(raw_urls), 1), 4)

        results: list[InferenceScore] = []
        for idx in range(len(raw_urls)):
            raw_p = min(max(float(raw_probs[idx]), 0.0), 1.0)
            cal_p = apply_calibration_scalar(raw_p, art.calibration)
            redir_unwrapped, wrap_host = (
                redirect_flags[idx]
                if redirect_flags and idx < len(redirect_flags)
                else (False, None)
            )
            cal_p, signals, safeguard_note = apply_domain_safeguard(
                raw_urls[idx],
                calibrated_prob=cal_p,
                allow_threshold=allow_thr,
                block_threshold=block_thr,
                redirect_unwrapped=redir_unwrapped,
                wrapper_host=wrap_host,
            )
            base_v, kafka_v, dispatch = classify_score(cal_p, allow_thr, block_thr)
            row_vals = feat_arr[idx].tolist()
            lex = {
                name: round(float(val), 6)
                for name, val in zip(art.feature_names, row_vals, strict=True)
            }
            results.append(
                InferenceScore(
                    raw_onnx_prob=round(raw_p, 6),
                    calibrated_prob=round(cal_p, 6),
                    allow_threshold=allow_thr,
                    block_threshold=block_thr,
                    base_verdict=base_v,
                    kafka_verdict=kafka_v,
                    dispatch_slow_path=dispatch,
                    lexical_features=lex,
                    feature_extract_ms=per_item_feat_ms,
                    onnx_ms=per_item_onnx_ms,
                    trusted_root_domain=signals.trusted_root_https,
                    brand_risk_tier=signals.brand_risk_tier,
                    safeguard_note=safeguard_note,
                )
            )
        return results, feat_ms, onnx_ms
