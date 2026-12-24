"""Quishing (QR-code phishing) offline decoder using OpenCV QRCodeDetector + decompression guards."""

from __future__ import annotations

import io
from collections.abc import Callable
from typing import Any

import cv2
import numpy as np
from PIL import Image

MAX_QR_BYTES = 8 * 1024 * 1024
Image.MAX_IMAGE_PIXELS = 25_000_000


def decode_qr_image_bytes(image_bytes: bytes) -> list[str]:
    """Decode zero, one, or multiple QR payloads cleanly from PNG/JPEG bytes."""
    if not image_bytes or len(image_bytes) > MAX_QR_BYTES:
        raise ValueError("QR image missing or exceeds 8MB limit")
    with Image.open(io.BytesIO(image_bytes)) as img:
        img.verify()
    with Image.open(io.BytesIO(image_bytes)) as im:
        rgb = np.asarray(im.convert("RGB"), dtype=np.uint8)
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)

    detector = cv2.QRCodeDetector()
    payloads: list[str] = []
    ok, decoded_info, _, _ = detector.detectAndDecodeMulti(bgr)
    if ok and decoded_info:
        payloads.extend(str(item).strip() for item in decoded_info if str(item).strip())
    if not payloads:
        single, _, _ = detector.detectAndDecode(bgr)
        if single and single.strip():
            payloads.append(single.strip())
    return list(dict.fromkeys(payloads))


def analyze_qr_code(
    image_bytes: bytes,
    *,
    url_scorer: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payloads = decode_qr_image_bytes(image_bytes)
    findings: list[dict[str, Any]] = []
    extracted_urls: list[str] = []
    assessments: list[dict[str, Any]] = []

    for payload in payloads:
        low = payload.lower()
        if low.startswith(("javascript:", "data:", "vbscript:")):
            findings.append(
                {
                    "signal_id": "qr_dangerous_uri_scheme",
                    "severity": "critical",
                    "confidence": 96,
                    "evidence": f"QR payload embeds unsafe script/data URI scheme ({low.split(':', 1)[0]})",
                    "source": "qr_decoder",
                }
            )
        elif low.startswith(("http://", "https://")):
            extracted_urls.append(payload[:512])
            if url_scorer:
                res = url_scorer(payload)
                assessments.append({"url": payload[:512], **res})
                v = str(res.get("verdict") or "").upper()
                if v in {"PHISHING", "MALICIOUS", "BLOCKED"}:
                    findings.append(
                        {
                            "signal_id": "qr_phishing_url",
                            "severity": "critical",
                            "confidence": 94,
                            "evidence": f"QR code encodes {v} URL",
                            "source": "url_correlation",
                        }
                    )

    weights = {"critical": 50, "high": 30, "medium": 18, "low": 8}
    score = min(100, sum(weights.get(str(f["severity"]), 0) for f in findings))
    verdict = "PHISHING" if score >= 70 else ("SUSPICIOUS" if score >= 35 else "BENIGN")
    return {
        "channel": "qr",
        "decoded_count": len(payloads),
        "payloads": payloads[:10],
        "extracted_urls": extracted_urls,
        "url_assessments": assessments,
        "findings": findings,
        "risk_score": score,
        "verdict": verdict,
    }
