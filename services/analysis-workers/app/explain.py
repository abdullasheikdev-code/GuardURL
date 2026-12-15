"""SHAP attribution for the fast-path LightGBM model (slow path only, never on the hot path)."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

ROOT_DIR = Path(__file__).resolve().parents[3]
DEFAULT_MODEL_PATH = ROOT_DIR / "ml" / "models" / "lightgbm_fast.joblib"


class ShapAttributor:
    """Wraps ``shap.TreeExplainer`` and returns plain, JSON-safe attributions."""

    def __init__(self, model: Any, feature_names: list[str], descriptions: dict[str, str]) -> None:
        import shap  # heavy import kept lazy so pure-logic modules stay light

        self._explainer = shap.TreeExplainer(model)
        self._names = feature_names
        self._descriptions = descriptions

    def explain(self, lexical_features: dict[str, float], top_k: int = 8) -> dict[str, Any]:
        missing = [name for name in self._names if name not in lexical_features]
        if missing:
            raise ValueError(f"lexical_features missing {len(missing)} model inputs: {missing[:3]}")
        row = np.asarray([[float(lexical_features[n]) for n in self._names]], dtype=np.float32)
        values = self._explainer.shap_values(row)
        expected = self._explainer.expected_value
        if isinstance(values, list):
            contrib = np.asarray(values[-1][0], dtype=np.float64)
            base = float(np.atleast_1d(expected)[-1])
        elif getattr(values, "ndim", 2) == 3:
            contrib = np.asarray(values[0, :, -1], dtype=np.float64)
            base = float(np.atleast_1d(expected)[-1])
        else:
            contrib = np.asarray(values[0], dtype=np.float64)
            base = float(np.atleast_1d(expected)[0])
        order = np.argsort(-np.abs(contrib))[:top_k]
        top = [
            {
                "feature": self._names[i],
                "label": self._descriptions.get(self._names[i], self._names[i]),
                "value": round(float(row[0, i]), 6),
                "contribution": round(float(contrib[i]), 6),
                "direction": "raises_risk" if contrib[i] > 0 else "lowers_risk",
            }
            for i in order
            if abs(contrib[i]) > 1e-9
        ]
        return {
            "method": "tree_shap",
            "units": "log_odds",
            "base_value": round(base, 6),
            "top_features": top,
        }


@lru_cache(maxsize=1)
def load_attributor() -> ShapAttributor:
    import joblib
    from guardurl_features import FEATURE_NAMES, load_feature_schema

    path = Path(os.environ.get("LIGHTGBM_MODEL_PATH", DEFAULT_MODEL_PATH))
    if not path.exists():
        raise FileNotFoundError(f"Model artifact not found at {path}; run the Phase 2 training.")
    schema = load_feature_schema()
    descriptions = {item["name"]: item["description"] for item in schema["features"]}
    return ShapAttributor(joblib.load(path), list(FEATURE_NAMES), descriptions)
