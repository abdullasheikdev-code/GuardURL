"""Lazy CLIP ViT-B/32 image embedder (512-d). Requires torch + transformers + Pillow.

Not installed in the Phase 5 verification environment, so it is intentionally NOT covered by the
automated tests; ``matcher.BrandIndex`` is tested with injected vectors.
"""

from __future__ import annotations

import io

import numpy as np

MODEL_ID = "openai/clip-vit-base-patch32"


class ClipEmbedder:
    def __init__(self, model_id: str = MODEL_ID) -> None:
        import torch
        from transformers import CLIPModel, CLIPProcessor

        self._torch = torch
        self._model = CLIPModel.from_pretrained(model_id).eval()
        self._processor = CLIPProcessor.from_pretrained(model_id)

    def embed_png(self, png_bytes: bytes) -> np.ndarray:
        from PIL import Image

        image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        inputs = self._processor(images=image, return_tensors="pt")
        with self._torch.no_grad():
            features = self._model.get_image_features(**inputs)
        return features[0].cpu().numpy().astype(np.float32)
