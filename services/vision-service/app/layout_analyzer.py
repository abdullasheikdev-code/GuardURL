"""OpenCV perceptual hashing, visual structural 512-d embeddings, and login/payment layout cues."""

from __future__ import annotations

from typing import Any

import cv2
import numpy as np

from .ocr import decode_screenshot_rgb


def compute_dhash(rgb: np.ndarray, hash_size: int = 8) -> int:
    """Compute 64-bit difference hash (dHash) over grayscale screenshot for clone detection."""
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    resized = cv2.resize(gray, (hash_size + 1, hash_size), interpolation=cv2.INTER_AREA)
    diff = resized[:, 1:] > resized[:, :-1]
    val = 0
    for bit in diff.flatten():
        val = (val << 1) | int(bool(bit))
    return val


def dhash_similarity(hash_a: int, hash_b: int, *, bits: int = 64) -> float:
    """Normalized [0, 1] Hamming similarity between two dHashes."""
    xor = (hash_a ^ hash_b).bit_count()
    return round(1.0 - (xor / max(1, bits)), 4)


def compute_structural_embedding_512(png_bytes: bytes) -> np.ndarray:
    """Deterministic OpenCV 512-d L2-unit visual signature (spatial grid + HSV + edge density).

    Matches ``BrandIndex`` and pgvector ``vector(512)`` schema cleanly on CPU when PyTorch CLIP is
    not active in the runtime container.
    """
    rgb = decode_screenshot_rgb(png_bytes)
    resized = cv2.resize(rgb, (160, 100), interpolation=cv2.INTER_AREA)
    hsv = cv2.cvtColor(resized, cv2.COLOR_RGB2HSV)
    gray = cv2.cvtColor(resized, cv2.COLOR_RGB2GRAY)
    edges = cv2.Canny(gray, 80, 180)

    # 8x8 spatial block mean RGB (192) + HSV (192) + edge density & gradient energy (128) = 512
    feats: list[np.ndarray] = []

    cell_h, cell_w = 100 // 8, 160 // 8  # 12 x 20
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)

    rgb_vec: list[float] = []
    hsv_vec: list[float] = []
    edge_vec: list[float] = []
    for r in range(8):
        for c in range(8):
            y0, y1 = r * cell_h, (r + 1) * cell_h
            x0, x1 = c * cell_w, (c + 1) * cell_w
            rgb_vec.extend((resized[y0:y1, x0:x1].mean(axis=(0, 1)) / 255.0).tolist())
            hsv_vec.extend((hsv[y0:y1, x0:x1].mean(axis=(0, 1)) / 255.0).tolist())
            e_mean = float(edges[y0:y1, x0:x1].mean() / 255.0)
            g_mean = float(np.mean(np.abs(gx[y0:y1, x0:x1]) + np.abs(gy[y0:y1, x0:x1])) / 255.0)
            edge_vec.extend([e_mean, g_mean])

    feats.append(np.asarray(rgb_vec, dtype=np.float32))
    feats.append(np.asarray(hsv_vec, dtype=np.float32))
    feats.append(np.asarray(edge_vec, dtype=np.float32))
    vec = np.concatenate(feats).astype(np.float32)  # 192 + 192 + 128 = 512
    norm = float(np.linalg.norm(vec))
    if norm <= 1e-8 or not np.isfinite(norm):
        vec[0] = 1.0
        return vec
    return vec / norm


def analyze_visual_layout(png_bytes: bytes) -> dict[str, Any]:
    """Inspect screenshot geometry for login cards, stacked form inputs, and perceptual hash."""
    rgb = decode_screenshot_rgb(png_bytes)
    h, w = rgb.shape[:2]
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    edges = cv2.Canny(gray, 50, 150)
    contours, _ = cv2.findContours(edges, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)

    card_boxes = 0
    input_like_boxes = 0
    page_area = max(1, h * w)
    center_x, center_y = w * 0.5, h * 0.5

    for cnt in contours:
        x, y, bw, bh = cv2.boundingRect(cnt)
        area = bw * bh
        if area < 400 or area > page_area * 0.85:
            continue
        aspect = bw / max(1.0, float(bh))
        # Wide thin rectangles typical of input fields or submit buttons
        if 3.2 <= aspect <= 18.0 and 18 <= bh <= 72 and bw >= 120:
            input_like_boxes += 1
        # Centered rectangular dialog/card typical of login portals
        cx = x + bw * 0.5
        cy = y + bh * 0.5
        if (
            0.55 <= aspect <= 2.2
            and bw >= 180
            and bh >= 160
            and abs(cx - center_x) < w * 0.25
            and abs(cy - center_y) < h * 0.28
        ):
            card_boxes += 1

    edge_density = float(np.mean(edges > 0))
    dhash_hex = f"{compute_dhash(rgb):016x}"
    login_layout_cue = (input_like_boxes >= 2 and card_boxes >= 1) or input_like_boxes >= 4

    return {
        "width": int(w),
        "height": int(h),
        "dhash_hex": dhash_hex,
        "edge_density": round(edge_density, 4),
        "centered_card_count": int(min(card_boxes, 20)),
        "input_like_box_count": int(min(input_like_boxes, 40)),
        "login_layout_cue": bool(login_layout_cue),
    }
