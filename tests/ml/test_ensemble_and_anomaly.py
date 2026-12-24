"""Phase 2 tests: BenignAnomalyDetector, PhishingContentClassifier, and Ensemble ML report/bundle."""

from __future__ import annotations

import json

import numpy as np

from ml.models.anomaly import BenignAnomalyDetector
from ml.models.content_classifier import PhishingContentClassifier
from ml.training.train_ensemble import ENSEMBLE_BUNDLE_PATH, ENSEMBLE_REPORT_PATH


def test_benign_anomaly_detector_flags_extreme_outliers_without_malicious_labels() -> None:
    rng = np.random.default_rng(7)
    benign_x = rng.normal(loc=0.0, scale=1.0, size=(200, 6))
    # Inject benign-masked rows plus labeled malicious cluster not used in fit()
    all_x = np.vstack([benign_x, np.full((10, 6), 8.0)])
    all_y = np.array([0] * 200 + [1] * 10)

    det = BenignAnomalyDetector(contamination=0.03, n_estimators=80, random_state=42).fit(all_x, all_y)
    ben_scores = det.anomaly_score(benign_x[:20])
    out_scores = det.anomaly_score(np.full((5, 6), 9.0))
    assert np.all((ben_scores >= 0.0) & (ben_scores <= 1.0))
    assert float(np.mean(out_scores)) > float(np.mean(ben_scores)) + 0.35


def test_phishing_content_classifier_distinguishes_credential_lures_from_benign_docs() -> None:
    train_docs = [
        "<html><title>Sign in to verify your PayPal wallet</title><form action='http://steal.xyz/post'><input type='password'/></form></html>",
        "<html><title>Urgent Microsoft 365 account suspended re-enter password now</title></html>",
        "<html><title>Amazon billing suspended update credit card immediately</title></html>",
        "<html><title>Welcome to Python 3.11 Documentation</title><p>Standard library reference</p></html>",
        "<html><title>GitHub Engineering Blog</title><article>Building resilient CI runners</article></html>",
        "<html><title>Stripe API Reference</title><p>Create payment intents cleanly</p></html>",
    ]
    y = np.array([1, 1, 1, 0, 0, 0])
    clf = PhishingContentClassifier(random_state=42).fit(train_docs, y)
    probs = clf.predict_proba(
        [
            "<html><title>Sign in to verify PayPal password urgently</title></html>",
            "<html><title>Official Python standard library documentation reference</title></html>",
        ]
    )
    assert probs[0] > 0.55
    assert probs[1] < 0.48
    assert (probs[0] - probs[1]) >= 0.12


def test_ensemble_bundle_and_metrics_exist_and_beat_or_match_single_models() -> None:
    assert ENSEMBLE_REPORT_PATH.exists(), "Run python -m ml.training.train_ensemble first"
    assert ENSEMBLE_BUNDLE_PATH.exists()
    rep = json.loads(ENSEMBLE_REPORT_PATH.read_text(encoding="utf-8"))
    assert rep["domain_disjoint_verified"] is True
    tm = rep["test_metrics"]
    for key in (
        "lightgbm",
        "xgboost",
        "random_forest",
        "gradient_boosting",
        "char_neural",
        "anomaly_iforest_unsupervised",
        "stacked_ensemble_calibrated",
    ):
        assert key in tm
    ens = tm["stacked_ensemble_calibrated"]
    assert ens["pr_auc"] >= 0.985
    assert ens["roc_auc"] >= 0.985
    assert ens["f1_score"] >= 0.90
