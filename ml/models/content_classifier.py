"""Lightweight phishing content & domain-reputation text classifier.

Operates strictly offline on extracted page snippets (title, form actions, visible prompt text)
and URL token sequences without invoking external APIs.
"""

from __future__ import annotations

import re
from typing import Iterable

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")


def extract_visible_text_for_classification(html_or_text: str, *, max_chars: int = 8000) -> str:
    """Strip markup into normalized plain text suitable for offline text classification."""
    clipped = (html_or_text or "")[: max_chars * 2]
    no_script = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", clipped)
    plain = _HTML_TAG_RE.sub(" ", no_script)
    return _WHITESPACE_RE.sub(" ", plain).strip()[:max_chars]


class PhishingContentClassifier:
    """TF-IDF word/char-ngram logistic classifier for credential-harvesting content."""

    def __init__(self, *, random_state: int = 42) -> None:
        self._pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        max_features=8000,
                        sublinear_tf=True,
                        lowercase=True,
                    ),
                ),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=600,
                        C=1.5,
                        random_state=random_state,
                    ),
                ),
            ]
        )

    def fit(self, documents: Iterable[str], labels: np.ndarray) -> PhishingContentClassifier:
        cleaned = [extract_visible_text_for_classification(d) for d in documents]
        self._pipeline.fit(cleaned, np.asarray(labels, dtype=int))
        return self

    def predict_proba(self, documents: Iterable[str]) -> np.ndarray:
        cleaned = [extract_visible_text_for_classification(d) for d in documents]
        return np.asarray(self._pipeline.predict_proba(cleaned)[:, 1], dtype=np.float64)
