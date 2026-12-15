"""Brand matching for vision-service: cosine similarity against the brand embedding index.

The embedding model (CLIP ViT-B/32, 512-d) is injected, so this module is pure numpy and fully
unit-testable. The production embedder lives in ``embedder.py`` and loads lazily.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

EMBEDDING_DIM = 512
DEFAULT_MATCH_THRESHOLD = 0.82  # conservative starting point; MUST be calibrated on labelled data


def registered_domain(host: str) -> str:
    return (_EXTRACTOR(host).top_domain_under_public_suffix or host).lower()


def _unit(vector: np.ndarray) -> np.ndarray:
    arr = np.asarray(vector, dtype=np.float32).reshape(-1)
    if arr.shape[0] != EMBEDDING_DIM:
        raise ValueError(f"embedding must have {EMBEDDING_DIM} dimensions, got {arr.shape[0]}")
    norm = float(np.linalg.norm(arr))
    if norm == 0.0 or not np.isfinite(norm):
        raise ValueError("embedding has zero or non-finite norm")
    return arr / norm


@dataclass(frozen=True, slots=True)
class BrandMatch:
    matched_brand: str | None
    official_domain: str | None
    similarity: float | None
    is_official_domain: bool


class BrandIndex:
    def __init__(self, brands: list[str], domains: list[str], embeddings: np.ndarray) -> None:
        if not (len(brands) == len(domains) == len(embeddings)):
            raise ValueError("brands, domains and embeddings must align")
        self._brands = brands
        self._domains = [d.lower() for d in domains]
        self._matrix = (
            np.stack([_unit(e) for e in embeddings])
            if len(embeddings)
            else np.zeros((0, EMBEDDING_DIM), dtype=np.float32)
        )

    def __len__(self) -> int:
        return len(self._brands)

    def match(
        self,
        screenshot_embedding: np.ndarray,
        host: str,
        threshold: float = DEFAULT_MATCH_THRESHOLD,
    ) -> BrandMatch:
        if len(self) == 0:
            return BrandMatch(None, None, None, False)
        sims = self._matrix @ _unit(screenshot_embedding)
        best = int(np.argmax(sims))
        similarity = float(sims[best])
        if similarity < threshold:
            return BrandMatch(None, None, round(similarity, 6), False)
        official = self._domains[best]
        return BrandMatch(
            matched_brand=self._brands[best],
            official_domain=official,
            similarity=round(similarity, 6),
            is_official_domain=registered_domain(host) == registered_domain(official),
        )
