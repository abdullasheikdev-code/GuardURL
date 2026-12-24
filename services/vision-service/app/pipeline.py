"""Unified Computer Vision phishing pipeline: OCR + OpenCV Layout/Clone + Brand Index.

Enforces the critical safety invariant:
  **Logo or visual similarity alone NEVER classifies a site as malicious.**
  Visual impersonation confirmation requires domain mismatch PLUS corroborating credential,
  payment/banking OCR text, login card layout geometry, or visual clone evidence.
"""

from __future__ import annotations

from typing import Any

from .brand_dataset import BrandReferenceTemplate, build_default_reference_templates
from .layout_analyzer import (
    analyze_visual_layout,
    compute_structural_embedding_512,
    dhash_similarity,
)
from .matcher import BrandIndex, registered_domain
from .ocr import BRAND_OFFICIAL_DOMAINS, extract_ocr_signals


def analyze_screenshot_visual_phishing(
    png_bytes: bytes,
    *,
    host: str,
    brand_index: BrandIndex | None = None,
    templates: list[BrandReferenceTemplate] | None = None,
    structural_threshold: float = 0.88,
) -> dict[str, Any]:
    """Run complete visual inspection and correlate visual cues strictly with domain identity."""
    if templates is None or brand_index is None:
        default_templates, default_index = build_default_reference_templates()
        templates = templates or default_templates
        brand_index = brand_index or default_index

    page_reg = registered_domain(host)
    ocr = extract_ocr_signals(png_bytes)
    layout = analyze_visual_layout(png_bytes)
    emb = compute_structural_embedding_512(png_bytes)
    brand_match = brand_index.match(emb, host, threshold=structural_threshold)

    page_dhash = int(layout["dhash_hex"], 16)
    best_clone_brand: str | None = None
    best_clone_sim = 0.0
    for tmpl in templates:
        sim = dhash_similarity(page_dhash, tmpl.dhash_int)
        if sim > best_clone_sim:
            best_clone_sim = sim
            best_clone_brand = tmpl.brand

    # Determine claimed brand cleanly (prefer explicit OCR brand evidence, fall back to structural index)
    claimed_brand: str | None = ocr["ocr_brands"][0] if ocr["ocr_brands"] else brand_match.matched_brand
    official_domain: str | None = (
        BRAND_OFFICIAL_DOMAINS.get(claimed_brand)
        if claimed_brand
        else brand_match.official_domain
    )
    is_official = bool(
        official_domain and page_reg and registered_domain(official_domain) == page_reg
    )

    has_credential_context = bool(ocr["credential_cues"] or ocr["payment_cues"])
    has_login_layout = bool(layout["login_layout_cue"])
    visual_clone_high = bool(best_clone_sim >= 0.82 and best_clone_brand is not None)

    visual_impersonation = bool(
        claimed_brand
        and not is_official
        and (has_credential_context or has_login_layout or visual_clone_high)
    )

    findings: list[dict[str, Any]] = []
    if visual_impersonation and claimed_brand:
        findings.append(
            {
                "signal_id": "visual_brand_impersonation",
                "severity": "critical" if (ocr["credential_cues"] or ocr["payment_cues"]) else "high",
                "confidence": 92 if ocr["ocr_brands"] else 82,
                "evidence": (
                    f"Page renders '{claimed_brand}' visual/OCR cues alongside "
                    f"{'payment/credential prompts' if has_credential_context else 'login card layout'} "
                    f"on non-official domain '{page_reg}' (official: '{official_domain}')"
                ),
                "source": "vision_service",
            }
        )
    elif claimed_brand and not is_official:
        findings.append(
            {
                "signal_id": "brand_mention_no_credential_lure",
                "severity": "info",
                "confidence": 65,
                "evidence": (
                    f"Brand name '{claimed_brand}' appears visually on '{page_reg}' without credential, "
                    "payment, or cloned login-form evidence; not classified as phishing by logo/text alone"
                ),
                "source": "vision_service",
            }
        )

    return {
        "host": host,
        "registered_domain": page_reg,
        "claimed_brand": claimed_brand,
        "official_domain": official_domain,
        "is_official_domain": is_official,
        "visual_impersonation_detected": visual_impersonation,
        "structural_similarity": brand_match.similarity,
        "clone_dhash_brand": best_clone_brand,
        "clone_dhash_similarity": best_clone_sim,
        "ocr": ocr,
        "layout": layout,
        "findings": findings,
    }
