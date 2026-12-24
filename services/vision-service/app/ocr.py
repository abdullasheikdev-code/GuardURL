"""OCR extraction and credential-bait text classification over sandbox screenshots.

Uses ``rapidocr_onnxruntime`` (CPU ONNX inference) with strict image-size/pixel decompression-bomb
limits and indirect prompt-injection sanitization before forwarding text to downstream copilot/SOC views.
"""

from __future__ import annotations

import io
import re
from functools import lru_cache
from typing import Any

import numpy as np
from PIL import Image

MAX_SCREENSHOT_BYTES = 15_000_000
MAX_IMAGE_PIXELS = 25_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

BRAND_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Microsoft": ("microsoft", "office 365", "microsoft 365", "outlook", "onedrive", "entra"),
    "Google": ("google", "gmail", "google workspace", "google drive"),
    "Apple": ("apple", "icloud", "apple id"),
    "Amazon": ("amazon", "prime video", "aws"),
    "PayPal": ("paypal", "pypl"),
    "Netflix": ("netflix",),
    "Meta": ("facebook", "instagram", "meta"),
    "Chase": ("chase", "jpmorgan"),
    "Bank of America": ("bank of america", "bofa"),
    "Stripe": ("stripe",),
    "Coinbase": ("coinbase",),
}

BRAND_OFFICIAL_DOMAINS: dict[str, str] = {
    "Microsoft": "microsoft.com",
    "Google": "google.com",
    "Apple": "apple.com",
    "Amazon": "amazon.com",
    "PayPal": "paypal.com",
    "Netflix": "netflix.com",
    "Meta": "meta.com",
    "Chase": "chase.com",
    "Bank of America": "bankofamerica.com",
    "Stripe": "stripe.com",
    "Coinbase": "coinbase.com",
}

CREDENTIAL_CUES = (
    "sign in",
    "log in",
    "login",
    "password",
    "verify your account",
    "verify account",
    "confirm your identity",
    "suspended",
    "unauthorized",
    "one-time",
    "verification code",
    "otp",
    "2fa",
    "passcode",
)

PAYMENT_BANKING_CUES = (
    "card number",
    "cvv",
    "expiration",
    "billing address",
    "bank account",
    "routing number",
    "wire transfer",
    "wallet seed",
    "recovery phrase",
    "update payment",
)

_INJECTION_STRIP_RE = re.compile(
    r"(?i)(?:ignore\s+previous\s+instructions|system\s+prompt|you\s+are\s+now|assistant\s*:)"
)


@lru_cache(maxsize=1)
def _get_ocr_engine() -> Any:
    from rapidocr_onnxruntime import RapidOCR

    return RapidOCR()


def decode_screenshot_rgb(png_bytes: bytes) -> np.ndarray:
    """Safely validate and decode image bytes into an RGB uint8 numpy array."""
    if not png_bytes or len(png_bytes) > MAX_SCREENSHOT_BYTES:
        raise ValueError("Screenshot missing or exceeds 15MB safety limit")
    with Image.open(io.BytesIO(png_bytes)) as img:
        img.verify()
    with Image.open(io.BytesIO(png_bytes)) as img_rgb:
        arr = np.asarray(img_rgb.convert("RGB"), dtype=np.uint8)
    return arr


def sanitize_ocr_text(text: str, *, max_len: int = 2000) -> str:
    """Remove control chars and known prompt-injection phrases from attacker-controlled OCR text."""
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", text or "")
    clean = _INJECTION_STRIP_RE.sub("[redacted-instruction]", clean)
    return re.sub(r"\s+", " ", clean).strip()[:max_len]


def extract_ocr_signals(png_bytes: bytes, *, min_conf: float = 0.45) -> dict[str, Any]:
    """Run RapidOCR over screenshot bytes and detect brand, credential, and payment text cues."""
    rgb = decode_screenshot_rgb(png_bytes)
    engine = _get_ocr_engine()
    raw_result, _ = engine(rgb)

    lines: list[dict[str, Any]] = []
    texts: list[str] = []
    for item in raw_result or []:
        # RapidOCR returns [box, text, score]
        if len(item) < 3:
            continue
        text = sanitize_ocr_text(str(item[1]), max_len=240)
        conf = float(item[2])
        if not text or conf < min_conf:
            continue
        texts.append(text)
        lines.append({"text": text, "confidence": round(conf, 4)})

    joined = " ".join(texts)
    joined_lower = joined.lower()

    matched_brands = [
        brand
        for brand, aliases in BRAND_KEYWORDS.items()
        if any(alias in joined_lower for alias in aliases)
    ]
    credential_hits = [cue for cue in CREDENTIAL_CUES if cue in joined_lower]
    payment_hits = [cue for cue in PAYMENT_BANKING_CUES if cue in joined_lower]

    return {
        "line_count": len(lines),
        "lines": lines[:60],
        "full_text": sanitize_ocr_text(joined),
        "ocr_brands": matched_brands,
        "credential_cues": credential_hits,
        "payment_cues": payment_hits,
    }
