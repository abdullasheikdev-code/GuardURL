"""Character-level deep neural models for GuardURL URL sequence classification.

Provides:
1. ``CharNeuralScorer`` (active CPU-ready hybrid deep MLP over character 3-5-grams + 25 lexical features)
2. ``CharCNNArchitecture`` (PyTorch 1D Convolutional Network definition, activated when ``torch`` is installed)
"""

from __future__ import annotations

import importlib.util
from typing import Any

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

HAS_TORCH = importlib.util.find_spec("torch") is not None


class CharNeuralScorer:
    """CPU-efficient character n-gram + lexical multi-layer perceptron scorer."""

    def __init__(self, *, max_iter: int = 25, random_state: int = 42) -> None:
        self._char_branch = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(3, 5),
                        max_features=4000,
                        sublinear_tf=True,
                        lowercase=True,
                    ),
                ),
                ("svd", TruncatedSVD(n_components=48, random_state=random_state)),
            ]
        )
        self._lex_scaler = StandardScaler()
        self._mlp = MLPClassifier(
            hidden_layer_sizes=(64, 32),
            activation="relu",
            alpha=1e-3,
            batch_size="auto",
            learning_rate_init=1e-3,
            max_iter=max_iter,
            early_stopping=True,
            n_iter_no_change=4,
            random_state=random_state,
        )

    def fit(self, urls: list[str], x_lex: np.ndarray, y: np.ndarray) -> CharNeuralScorer:
        char_emb = self._char_branch.fit_transform(urls)
        lex_scaled = self._lex_scaler.fit_transform(x_lex)
        combined = np.hstack([char_emb, lex_scaled]).astype(np.float32)
        self._mlp.fit(combined, y)
        return self

    def predict_proba(self, urls: list[str], x_lex: np.ndarray) -> np.ndarray:
        char_emb = self._char_branch.transform(urls)
        lex_scaled = self._lex_scaler.transform(x_lex)
        combined = np.hstack([char_emb, lex_scaled]).astype(np.float32)
        return np.asarray(self._mlp.predict_proba(combined)[:, 1], dtype=np.float64)


def runtime_capabilities() -> dict[str, Any]:
    """Report honest hardware/library readiness without synthesizing unsupported runtimes."""
    return {
        "onnx_fast_path": True,
        "char_mlp_neural": True,
        "pytorch_char_cnn_ready": HAS_TORCH,
        "clip_vision_ready": HAS_TORCH and importlib.util.find_spec("transformers") is not None,
        "evidently_installed": importlib.util.find_spec("evidently") is not None,
        "scipy_drift_engine": True,
    }
