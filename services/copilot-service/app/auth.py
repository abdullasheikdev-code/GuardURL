"""Zero-trust HS256 JWT authentication and credential redaction for copilot-service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Header, HTTPException, status

ROOT_DIR = Path(__file__).resolve().parents[3]
load_dotenv(ROOT_DIR / ".env", override=False)

_DEFAULT_PLACEHOLDER_JWT = "guardurl-dev-jwt-secret-change-in-production-32b"
_ENV_MODE = (os.environ.get("GUARDURL_ENV") or os.environ.get("NODE_ENV") or "development").strip().lower()
_RAW_JWT_SECRET = os.environ.get("JWT_SECRET", "").strip()
if _ENV_MODE == "production" and (
    len(_RAW_JWT_SECRET) < 32 or _RAW_JWT_SECRET == _DEFAULT_PLACEHOLDER_JWT
):
    raise RuntimeError(
        "JWT_SECRET must be at least 32 characters and non-placeholder in production."
    )

JWT_SECRET = _RAW_JWT_SECRET or _DEFAULT_PLACEHOLDER_JWT
_CRED_RE = re.compile(r"(https?://)([^/@\s]+@)", re.IGNORECASE)


def sanitize_url(url: str) -> str:
    return _CRED_RE.sub(r"\1REDACTED@", url)


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def encode_hs256_jwt(payload: dict[str, Any], secret: str = JWT_SECRET) -> str:
    header_b64 = _b64url_encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_hs256_jwt(token: str, secret: str = JWT_SECRET) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid token format")
    header_b64, payload_b64, sig_b64 = parts
    header = json.loads(_b64url_decode(header_b64))
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise ValueError("Unsupported JWT algorithm")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid JWT signature")
    claims = json.loads(_b64url_decode(payload_b64))
    if not isinstance(claims, dict):
        raise ValueError("Invalid JWT claims")
    exp = claims.get("exp")
    if exp is not None and float(exp) <= time.time():
        raise ValueError("JWT expired")
    return claims


@dataclass(frozen=True, slots=True)
class CopilotPrincipal:
    actor_id: str
    tenant_id: str
    tenant_slug: str
    role: str
    plan_tier: str


def verify_bearer_token(authorization: str | None = Header(default=None)) -> CopilotPrincipal:
    """Resolve authenticated identity and tenant_id strictly from JWT claims."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token",
        )
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Empty token")

    try:
        claims = decode_hs256_jwt(token, JWT_SECRET)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid authentication token: {exc.__class__.__name__}",
        ) from exc

    tenant_id = str(claims.get("tenant_id") or "").strip()
    if not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing required tenant_id claim",
        )

    return CopilotPrincipal(
        actor_id=str(claims.get("sub") or "analyst"),
        tenant_id=tenant_id,
        tenant_slug=str(claims.get("tenant_slug") or "workspace"),
        role=str(claims.get("role") or "VIEWER"),
        plan_tier=str(claims.get("plan_tier") or "pro").lower(),
    )
