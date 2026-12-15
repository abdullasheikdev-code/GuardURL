"""Phase 7 MLOps drift computation and hybrid neural scorer tests."""

from __future__ import annotations

import numpy as np

from ml.models.char_cnn import CharNeuralScorer, runtime_capabilities
from ml.monitoring.drift_monitor import compute_psi


def test_psi_is_near_zero_for_identical_distributions_and_high_on_shift() -> None:
    rng = np.random.default_rng(42)
    ref = rng.normal(0.0, 1.0, size=1000)
    same = rng.normal(0.0, 1.0, size=1000)
    shifted = rng.normal(2.5, 1.0, size=1000)

    assert compute_psi(ref, same) < 0.05
    assert compute_psi(ref, shifted) > 0.25


def test_char_neural_scorer_trains_and_outputs_valid_probabilities() -> None:
    urls = [
        "https://docs.python.org/3/library/json.html",
        "https://en.wikipedia.org/wiki/Security",
        "https://github.com/features",
        "https://www.mozilla.org/en-US/",
        "https://stripe.com/docs/api",
        "https://developer.mozilla.org/en-US/docs/Web",
        "http://paypa1-secure-verify.xyz/login/update",
        "http://198.51.100.24:8443/account/verify",
        "http://micros0ft-auth-confirm.top/signin",
        "http://wallet-update-security.info/login",
        "http://bank-verify-session.club/auth",
        "http://support-appleid-unlock.xyz/verify",
    ]
    x_lex = np.random.default_rng(7).normal(size=(len(urls), 25)).astype(np.float32)
    y = np.asarray([0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1], dtype=np.int64)

    model = CharNeuralScorer(max_iter=15, random_state=42).fit(urls, x_lex, y)
    probs = model.predict_proba(urls, x_lex)
    assert probs.shape == (len(urls),)
    assert np.all((probs >= 0.0) & (probs <= 1.0))


def test_runtime_capabilities_reports_honest_flags() -> None:
    caps = runtime_capabilities()
    assert caps["onnx_fast_path"] is True
    assert caps["char_mlp_neural"] is True
    assert caps["scipy_drift_engine"] is True
