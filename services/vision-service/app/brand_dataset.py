"""First-party reference brand templates & structural index builder for GuardURL Vision."""

from __future__ import annotations

import io
from dataclasses import dataclass

import numpy as np
from PIL import Image, ImageDraw

from .layout_analyzer import compute_dhash, compute_structural_embedding_512
from .matcher import BrandIndex
from .ocr import BRAND_OFFICIAL_DOMAINS


@dataclass(frozen=True, slots=True)
class BrandReferenceTemplate:
    brand: str
    official_domain: str
    primary_rgb: tuple[int, int, int]
    accent_rgb: tuple[int, int, int]
    dhash_int: int
    embedding_512: np.ndarray


_BRAND_PALETTES: dict[str, tuple[tuple[int, int, int], tuple[int, int, int]]] = {
    "Microsoft": ((243, 246, 250), (0, 103, 184)),
    "Google": ((255, 255, 255), (26, 115, 232)),
    "Apple": ((245, 245, 247), (0, 113, 227)),
    "Amazon": ((255, 255, 255), (255, 153, 0)),
    "PayPal": ((245, 247, 250), (0, 48, 135)),
    "Netflix": ((20, 20, 20), (229, 9, 20)),
    "Meta": ((240, 242, 245), (24, 119, 242)),
    "Chase": ((248, 250, 252), (17, 122, 202)),
    "Bank of America": ((250, 250, 252), (227, 24, 55)),
    "Stripe": ((247, 249, 252), (99, 91, 255)),
    "Coinbase": ((255, 255, 255), (0, 82, 255)),
}


def render_reference_login_template_png(
    brand: str,
    *,
    prompt_line: str = "Sign in to your account",
    include_password_box: bool = True,
) -> bytes:
    """Render a clean, first-party canonical UI test template (zero copyrighted logos)."""
    bg, accent = _BRAND_PALETTES.get(brand, ((248, 250, 252), (15, 118, 110)))
    img = Image.new("RGB", (640, 420), bg)
    draw = ImageDraw.Draw(img)
    # Centered auth card
    draw.rectangle([160, 50, 480, 360], fill=(255, 255, 255), outline=(180, 190, 205), width=2)
    draw.rectangle([185, 72, 215, 96], fill=accent)
    draw.text((228, 76), f"{brand} Account", fill=(20, 30, 45))
    draw.text((185, 120), prompt_line, fill=(35, 45, 60))
    # Stacked email & password inputs
    draw.rectangle([185, 155, 455, 190], fill=(252, 253, 255), outline=(150, 165, 180), width=2)
    draw.text((195, 165), "Email address", fill=(110, 120, 135))
    if include_password_box:
        draw.rectangle([185, 205, 455, 240], fill=(252, 253, 255), outline=(150, 165, 180), width=2)
        draw.text((195, 215), "Password", fill=(110, 120, 135))
    # Submit button
    draw.rectangle([185, 265, 455, 305], fill=accent)
    draw.text((290, 278), "Sign In", fill=(255, 255, 255))

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def build_default_reference_templates() -> tuple[list[BrandReferenceTemplate], BrandIndex]:
    """Build in-memory reference templates and BrandIndex using structural 512-d vectors."""
    templates: list[BrandReferenceTemplate] = []
    brands: list[str] = []
    domains: list[str] = []
    vecs: list[np.ndarray] = []

    for brand, domain in BRAND_OFFICIAL_DOMAINS.items():
        bg, accent = _BRAND_PALETTES[brand]
        png = render_reference_login_template_png(brand)
        vec = compute_structural_embedding_512(png)
        with Image.open(io.BytesIO(png)) as im:
            dhash_val = compute_dhash(np.asarray(im.convert("RGB"), dtype=np.uint8))
        templates.append(
            BrandReferenceTemplate(
                brand=brand,
                official_domain=domain,
                primary_rgb=bg,
                accent_rgb=accent,
                dhash_int=dhash_val,
                embedding_512=vec,
            )
        )
        brands.append(brand)
        domains.append(domain)
        vecs.append(vec)

    index = BrandIndex(brands=brands, domains=domains, embeddings=np.stack(vecs))
    return templates, index
