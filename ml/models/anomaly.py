"""Unsupervised benign-trained anomaly detection for zero-day URL outlier scoring."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


class BenignAnomalyDetector:
    """Fits an IsolationForest strictly on verified benign samples to flag structural outliers."""

    def __init__(
        self,
        *,
        contamination: float = 0.03,
        n_estimators: int = 150,
        random_state: int = 42,
    ) -> None:
        self._scaler = StandardScaler()
        self._iforest = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            max_samples="auto",
            random_state=random_state,
            n_jobs=1,
        )
        self._low_score: float = -0.35
        self._high_score: float = 0.35

    def fit(self, x_features: np.ndarray, y_labels: np.ndarray) -> BenignAnomalyDetector:
        """Fit strictly on benign rows (y == 0) so malicious labels never leak."""
        benign_mask = np.asarray(y_labels, dtype=int) == 0
        if not np.any(benign_mask):
            raise ValueError("BenignAnomalyDetector requires at least one benign training sample")
        x_ben = np.asarray(x_features[benign_mask], dtype=np.float64)
        x_scaled = self._scaler.fit_transform(x_ben)
        self._iforest.fit(x_scaled)
        raw_ben = -self._iforest.decision_function(x_scaled)
        # Anchor normalization bounds strictly on benign training quantiles
        self._low_score = float(np.quantile(raw_ben, 0.05))
        self._high_score = float(max(np.quantile(raw_ben, 0.995), self._low_score + 1e-4))
        return self

    def anomaly_score(self, x_features: np.ndarray) -> np.ndarray:
        """Return bounded [0, 1] outlier scores where higher means further from benign norm."""
        x_scaled = self._scaler.transform(np.asarray(x_features, dtype=np.float64))
        raw = -self._iforest.decision_function(x_scaled)
        normed = (raw - self._low_score) / max(self._high_score - self._low_score, 1e-6)
        return np.asarray(np.clip(normed, 0.0, 1.0), dtype=np.float64)
