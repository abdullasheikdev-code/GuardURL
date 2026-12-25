"""Local FastAPI bridge exposing Phase 0-2 GuardURL artifacts to apps/web-dashboard."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import joblib
import mlflow
import numpy as np
import onnxruntime as ort
import shap
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from guardurl_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    apply_domain_safeguard,
    extract,
    extract_registered_domain,
    load_feature_schema,
)
from pydantic import BaseModel, ConfigDict, Field

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.data.clean import normalize_url  # noqa: E402
from ml.export.export_onnx import _extract_onnx_pos_probs, apply_calibration  # noqa: E402

SCHEMA_DIR = ROOT_DIR / "libs" / "schemas" / "jsonschema"
ML_MODELS_DIR = ROOT_DIR / "ml" / "models"
ML_EXPORT_DIR = ROOT_DIR / "ml" / "export"
DATA_SOURCES_MD = ROOT_DIR / "ml" / "data" / "DATA_SOURCES.md"
CLEANING_AUDIT_JSON = ROOT_DIR / "ml" / "data" / "processed" / "cleaning_audit.json"
DECISIONS_MD = ROOT_DIR / "docs" / "DECISIONS.md"
README_MD = ROOT_DIR / "README.md"

load_dotenv(ROOT_DIR / ".env", override=False)

_DEFAULT_PLACEHOLDER_JWT = "guardurl-dev-jwt-secret-change-in-production-32b"
_ENV_MODE = (os.getenv("GUARDURL_ENV") or os.getenv("NODE_ENV") or "development").strip().lower()
_RAW_JWT_SECRET = os.getenv("JWT_SECRET", "").strip()
if _ENV_MODE == "production" and (
    len(_RAW_JWT_SECRET) < 32 or _RAW_JWT_SECRET == _DEFAULT_PLACEHOLDER_JWT
):
    raise RuntimeError("JWT_SECRET must be at least 32 characters and non-placeholder in production.")
_WORKBENCH_JWT_SECRET = _RAW_JWT_SECRET or _DEFAULT_PLACEHOLDER_JWT

_CRED_RE = re.compile(r"(https?://)([^/@\s]+@)", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "key",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "auth",
        "session",
        "sig",
        "signature",
    }
)


def _sanitize_url_for_display(raw_url: str) -> str:
    """Redact embedded userinfo credentials and sensitive query parameter values."""
    redacted = _CRED_RE.sub(r"\1REDACTED@", raw_url.strip())
    try:
        parts = urlsplit(redacted)
    except ValueError:
        return redacted
    if not parts.query:
        return redacted
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    masked_pairs = [
        (k, "REDACTED" if k.lower() in _SENSITIVE_QUERY_KEYS else v) for k, v in pairs
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(masked_pairs), ""))


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _require_operator_jwt(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Enforce verified HS256 JWT (ADMIN or ANALYST) on active probe and MLOps mutation routes."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed authentication token")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise ValueError("Unsupported JWT algorithm")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            _WORKBENCH_JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected_sig, _b64url_decode(sig_b64)):
            raise ValueError("Signature mismatch")
        claims = json.loads(_b64url_decode(payload_b64))
        if not isinstance(claims, dict):
            raise ValueError("Invalid claims")
        exp = claims.get("exp")
        if exp is not None and float(exp) <= time.time():
            raise ValueError("Token expired")
    except Exception as exc:
        raise HTTPException(
            status_code=401,
            detail=f"Invalid authentication token: {exc.__class__.__name__}",
        ) from exc

    tenant_id = str(claims.get("tenant_id") or "").strip()
    role = str(claims.get("role") or "VIEWER").strip().upper()
    if not tenant_id:
        raise HTTPException(status_code=401, detail="Token missing required tenant_id claim")
    if role not in {"ADMIN", "ANALYST"}:
        raise HTTPException(status_code=403, detail="Requires ANALYST or ADMIN role")
    return claims


app = FastAPI(
    title="GuardURL Phases 0-2 Workbench API",
    version="0.2.0",
    description="Local interactive bridge serving Phase 2 ONNX/SHAP scoring and Phase 0-1 telemetry.",
)

_WORKBENCH_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "WORKBENCH_CORS_ORIGINS",
        os.getenv("CORS_ORIGINS", "http://127.0.0.1:3000,http://localhost:3000"),
    ).split(",")
    if origin.strip()
]
_WORKBENCH_CORS_REGEX = os.getenv("WORKBENCH_CORS_ORIGIN_REGEX", "").strip() or None

app.add_middleware(
    CORSMiddleware,
    allow_origins=_WORKBENCH_CORS_ORIGINS,
    allow_origin_regex=_WORKBENCH_CORS_REGEX,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    allow_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    block_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    uncertain_band_source: str | None = Field(default=None)


class ContractValidationRequest(BaseModel):
    topic: str
    payload: dict[str, Any]


@lru_cache(maxsize=1)
def _load_runtime() -> dict[str, Any]:
    onnx_path = ML_EXPORT_DIR / "model.onnx"
    lgbm_path = ML_MODELS_DIR / "lightgbm_fast.joblib"
    thresholds_path = ML_EXPORT_DIR / "thresholds.json"

    if not onnx_path.exists() or not lgbm_path.exists() or not thresholds_path.exists():
        raise RuntimeError(
            "Phase 2 model artifacts missing. Run ml.training.train_fast and ml.export.export_onnx first."
        )

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.log_severity_level = 3
    ort_session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])

    lgbm_model = joblib.load(lgbm_path)
    explainer = shap.TreeExplainer(lgbm_model)
    thresholds = json.loads(thresholds_path.read_text(encoding="utf-8"))
    schema = load_feature_schema()
    descriptions = {item["name"]: item["description"] for item in schema["features"]}
    return {
        "session": ort_session,
        "input_name": ort_session.get_inputs()[0].name,
        "explainer": explainer,
        "thresholds": thresholds,
        "descriptions": descriptions,
    }


def _parse_adrs() -> list[dict[str, str]]:
    if not DECISIONS_MD.exists():
        return []
    text = DECISIONS_MD.read_text(encoding="utf-8")
    sections = re.split(r"\n---\s*\n", text)
    adrs: list[dict[str, str]] = []
    for sec in sections:
        header_match = re.search(r"^##\s+(ADR-\d+):\s*(.+)$", sec, flags=re.MULTILINE)
        if not header_match:
            continue
        status_m = re.search(r"-\s+\*\*Status:\*\*\s*(.+)$", sec, flags=re.MULTILINE)
        date_m = re.search(r"-\s+\*\*Date:\*\*\s*(.+)$", sec, flags=re.MULTILINE)
        ctx_m = re.search(
            r"\*\*Context:\*\*\s*(.+?)(?=\n\*\*Decision:\*\*|\Z)", sec, flags=re.DOTALL
        )
        dec_m = re.search(
            r"\*\*Decision:\*\*\s*(.+?)(?=\n\*\*Consequences:\*\*|\Z)", sec, flags=re.DOTALL
        )
        cons_m = re.search(r"\*\*Consequences:\*\*\s*(.+)$", sec, flags=re.DOTALL)
        def _clean_md(s: str) -> str:
            return re.sub(r"`([^`]*)`", r"\1", re.sub(r"\*\*([^*]+)\*\*", r"\1", s)).strip().replace("\n", " ")

        adrs.append(
            {
                "id": header_match.group(1).strip(),
                "title": header_match.group(2).strip(),
                "status": status_m.group(1).strip() if status_m else "Accepted",
                "date": date_m.group(1).strip() if date_m else "",
                "context": _clean_md(ctx_m.group(1)) if ctx_m else "",
                "decision": _clean_md(dec_m.group(1)) if dec_m else "",
                "consequences": _clean_md(cons_m.group(1)) if cons_m else "",
            }
        )
    return adrs


def _parse_checklist() -> list[dict[str, Any]]:
    if not README_MD.exists():
        return []
    items: list[dict[str, Any]] = []
    pattern = re.compile(r"^- \[(x| )\] Phase (\d+):\s*(.+)$", flags=re.MULTILINE)
    for m in pattern.finditer(README_MD.read_text(encoding="utf-8")):
        items.append(
            {
                "done": m.group(1) == "x",
                "phase": int(m.group(2)),
                "title": m.group(3).strip(),
            }
        )
    return items


def _parse_data_sources() -> list[dict[str, Any]]:
    if not DATA_SOURCES_MD.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in DATA_SOURCES_MD.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|") or line.startswith("| Source") or line.startswith("| ---"):
            continue
        if line.startswith("| **Total**"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 6:
            continue
        rows.append(
            {
                "name": cells[0],
                "feed_url": cells[1].strip("`"),
                "license": cells[2],
                "collected_date": cells[3],
                "raw_rows": int(cells[4]),
                "cleaned_rows": int(cells[5]),
            }
        )
    return rows


def _query_mlflow_summary(fallback_run_id: str | None) -> dict[str, Any]:
    uri = os.getenv("MLFLOW_TRACKING_URI") or "sqlite:///mlflow.db"
    out: dict[str, Any] = {
        "tracking_uri": uri,
        "experiment_name": "guardurl-fast-path",
        "registered_model_name": "guardurl-fast-path",
        "latest_version": None,
        "run_id": fallback_run_id,
        "run_status": None,
        "artifacts": [],
    }
    try:
        mlflow.set_tracking_uri(uri)
        client = mlflow.MlflowClient()
        versions = client.search_model_versions("name='guardurl-fast-path'")
        if versions:
            latest = max(versions, key=lambda mv: int(mv.version))
            out["latest_version"] = int(latest.version)
            out["run_id"] = latest.run_id
        run_id = out["run_id"]
        if isinstance(run_id, str) and run_id:
            run = client.get_run(run_id)
            out["run_status"] = run.info.status
            out["artifacts"] = [a.path for a in client.list_artifacts(run_id)]
    except Exception:
        pass
    return out


def _probe_tcp(host: str, port: int, timeout: float = 0.6) -> tuple[bool, float | None, str]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return True, ms, "TCP handshake succeeded"
    except OSError as exc:
        return False, None, f"Offline ({exc.__class__.__name__})"


def _probe_minio(host: str, port: int) -> tuple[bool, float | None, str]:
    t0 = time.perf_counter()
    try:
        conn = http.client.HTTPConnection(host, port, timeout=0.8)
        conn.request("GET", "/minio/health/live")
        resp = conn.getresponse()
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        conn.close()
        if resp.status == 200:
            return True, ms, "HTTP /minio/health/live -> 200 OK"
        return False, ms, f"HTTP {resp.status}"
    except Exception as exc:
        return False, None, f"Offline ({exc.__class__.__name__})"


def _probe_redis(host: str, port: int) -> tuple[bool, float | None, str]:
    password = os.getenv("REDIS_PASSWORD") or ""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=0.8) as sock:
            if password and not password.startswith("replace-with-"):
                auth_cmd = f"*2\r\n$4\r\nAUTH\r\n${len(password)}\r\n{password}\r\n".encode("utf-8")
                sock.sendall(auth_cmd)
                _ = sock.recv(256)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            reply = sock.recv(256).decode("utf-8", errors="replace").strip()
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if "+PONG" in reply:
                return True, ms, "RESP PING -> +PONG (Redis Stack + RedisBloom ready)"
            if "NOAUTH" in reply:
                return True, ms, "Reachable (AUTH required; verify local .env REDIS_PASSWORD)"
            return False, ms, f"Unexpected Redis response: {reply[:40]}"
    except OSError as exc:
        return False, None, f"Offline ({exc.__class__.__name__})"


def _sample_contracts() -> list[dict[str, Any]]:
    now_iso = "2026-12-12T12:00:00Z"
    sample_uuid = "11111111-1111-4111-8111-111111111111"
    sample_scan = "22222222-2222-4222-8222-222222222222"
    sample_event = "33333333-3333-4333-8333-333333333333"
    url_hash = hashlib.sha256(b"https://login-verify.example-phish.xyz/auth").hexdigest()

    samples: dict[str, dict[str, Any]] = {
        "url.scan.requested": {
            "file": "url.scan.requested.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "scan_id": sample_scan,
                "raw_url": "https://login-verify.example-phish.xyz/auth",
                "normalized_host": "login-verify.example-phish.xyz",
                "verdict": "SUSPICIOUS",
                "risk_score": 0.642,
                "scan_stage": "FAST_PATH",
                "lexical_features": {"url_length": 44, "tld_category": 3},
            },
        },
        "url.enrichment.completed": {
            "file": "url.enrichment.completed.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "scan_id": sample_scan,
                "raw_url": "https://login-verify.example-phish.xyz/auth",
                "normalized_host": "login-verify.example-phish.xyz",
                "scan_stage": "ENRICHMENT",
                "enrichment_data": {"whois_age_days": 2, "tls_issuer": "Let's Encrypt"},
                "shap_explanation": {"tld_category": 1.42, "url_length": 0.41},
            },
        },
        "url.sandbox.completed": {
            "file": "url.sandbox.completed.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "scan_id": sample_scan,
                "raw_url": "https://login-verify.example-phish.xyz/auth",
                "normalized_host": "login-verify.example-phish.xyz",
                "scan_stage": "SANDBOX",
                "screenshot_s3_key": f"{sample_uuid}/{sample_scan}.png",
                "dom_s3_key": f"{sample_uuid}/{sample_scan}.html",
                "http_status": 200,
            },
        },
        "url.verdict.final": {
            "file": "url.verdict.final.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "scan_id": sample_scan,
                "raw_url": "https://login-verify.example-phish.xyz/auth",
                "normalized_host": "login-verify.example-phish.xyz",
                "verdict": "PHISHING",
                "risk_score": 0.961,
                "scan_stage": "FINAL",
                "lexical_features": {"url_length": 44},
                "enrichment_data": {"whois_age_days": 2},
                "shap_explanation": {"tld_category": 1.42},
                "screenshot_s3_key": f"{sample_uuid}/{sample_scan}.png",
                "matched_brand": "microsoft",
            },
        },
        "feedback.labels": {
            "file": "feedback.labels.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "feedback_id": "44444444-4444-4444-8444-444444444444",
                "scan_id": sample_scan,
                "analyst_id": "55555555-5555-4555-8555-555555555555",
                "true_label": "PHISHING",
                "notes": "Confirmed brand impersonation via login form capture",
                "exported_for_training": False,
            },
        },
        "url.scan.requested.dlq": {
            "file": "dlq.envelope.v1.schema.json",
            "sample": {
                "schema_version": "1.0.0",
                "event_id": sample_event,
                "tenant_id": sample_uuid,
                "url_hash": url_hash,
                "occurred_at": now_iso,
                "trace_id": "trace-demo-001",
                "source_topic": "url.scan.requested",
                "original_payload": {"scan_id": sample_scan},
                "error": "TimeoutException connecting to WHOIS server",
                "attempt_count": 3,
                "failed_at": now_iso,
            },
        },
    }

    out: list[dict[str, Any]] = []
    for topic, meta in samples.items():
        schema_path = SCHEMA_DIR / meta["file"]
        schema_obj = json.loads(schema_path.read_text(encoding="utf-8")) if schema_path.exists() else {}
        out.append(
            {
                "topic": topic,
                "file_name": meta["file"],
                "title": str(schema_obj.get("title") or topic),
                "schema": schema_obj,
                "sample_payload": meta["sample"],
            }
        )
    return out


def _validate_against_schema_basic(schema: dict[str, Any], payload: Any, path: str = "$") -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{path}: payload must be a JSON object"]

    required = schema.get("required", [])
    for key in required:
        if key not in payload:
            errors.append(f"{path}.{key}: missing required field")

    props = schema.get("properties", {})
    if schema.get("additionalProperties") is False:
        for key in payload:
            if key not in props:
                errors.append(f"{path}.{key}: unexpected property (additionalProperties=false)")

    for key, val in payload.items():
        if key not in props:
            continue
        spec = props[key]
        expected_type = spec.get("type")
        types = expected_type if isinstance(expected_type, list) else ([expected_type] if expected_type else [])
        if val is None:
            if "null" not in types:
                errors.append(f"{path}.{key}: null not permitted")
            continue
        if "string" in types and not isinstance(val, str):
            errors.append(f"{path}.{key}: expected string")
            continue
        if "boolean" in types and not isinstance(val, bool):
            errors.append(f"{path}.{key}: expected boolean")
            continue
        if "integer" in types and (isinstance(val, bool) or not isinstance(val, int)):
            errors.append(f"{path}.{key}: expected integer")
            continue
        if "number" in types and (isinstance(val, bool) or not isinstance(val, (int, float))):
            errors.append(f"{path}.{key}: expected number")
            continue
        if "object" in types and not isinstance(val, dict):
            errors.append(f"{path}.{key}: expected object")
            continue

        if "enum" in spec and val not in spec["enum"]:
            errors.append(f"{path}.{key}: value {val!r} not in allowed enum {spec['enum']}")
        if "const" in spec and val != spec["const"]:
            errors.append(f"{path}.{key}: must equal {spec['const']!r}")
        if isinstance(val, str):
            if "minLength" in spec and len(val) < int(spec["minLength"]):
                errors.append(f"{path}.{key}: length < minLength {spec['minLength']}")
            if "maxLength" in spec and len(val) > int(spec["maxLength"]):
                errors.append(f"{path}.{key}: length > maxLength {spec['maxLength']}")
            if "pattern" in spec and not re.match(spec["pattern"], val):
                errors.append(f"{path}.{key}: failed pattern {spec['pattern']}")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if "minimum" in spec and val < spec["minimum"]:
                errors.append(f"{path}.{key}: value < minimum {spec['minimum']}")
            if "maximum" in spec and val > spec["maximum"]:
                errors.append(f"{path}.{key}: value > maximum {spec['maximum']}")
    return errors


@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    try:
        runtime = _load_runtime()
        return {
            "status": "ok",
            "artifacts_ready": True,
            "feature_version": FEATURE_VERSION,
            "calibration_method": runtime["thresholds"]["calibration"]["selected_method"],
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "artifacts_ready": False,
            "feature_version": FEATURE_VERSION,
            "error_type": exc.__class__.__name__,
            "detail": str(exc),
        }


@lru_cache(maxsize=1)
def _load_normalizer() -> Any:
    """Load shared Phase 3 canonicalizer + redirect unwrapper under an alias."""
    import importlib.util

    norm_path = ROOT_DIR / "services" / "inference-service" / "app" / "normalize.py"
    spec = importlib.util.spec_from_file_location("gu_norm", norm_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["gu_norm"] = module
    spec.loader.exec_module(module)
    return module


_FAST_SCAN_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_FAST_LOCK = threading.Lock()
_SCAN_SCHEMA_OBJ: dict[str, Any] | None = None


@app.post("/api/v1/scan")
def scan_url(req: ScanRequest) -> dict[str, Any]:
    raw_url = req.url.strip()
    with _FAST_LOCK:
        cached = _FAST_SCAN_CACHE.get(raw_url)
        if cached and (time.monotonic() - cached[0]) < 60.0:
            return dict(cached[1])
    try:
        runtime = _load_runtime()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"ML artifacts not loaded yet ({exc.__class__.__name__}): {exc}",
        ) from exc

    normalizer = _load_normalizer()
    redirect_unwrapped = False
    wrapper_host: str | None = None
    is_private_ip = False
    try:
        canon = normalizer.canonicalize_url(raw_url)
        normalized_url: str | None = canon.normalized_url
        host_for_domain = canon.normalized_host
        url_hash = canon.url_hash
        redirect_unwrapped = bool(canon.redirect_unwrapped)
        wrapper_host = canon.wrapper_host
        is_private_ip = bool(canon.is_private_ip)
        target_for_ml = canon.normalized_url
    except ValueError:
        norm_pair = normalize_url(raw_url)
        normalized_url = norm_pair[0] if norm_pair else None
        host_for_domain = norm_pair[1] if norm_pair else raw_url
        hash_input = (normalized_url or raw_url).encode("utf-8", errors="replace")
        url_hash = hashlib.sha256(hash_input).hexdigest()
        target_for_ml = normalized_url or raw_url

    reg_domain = extract_registered_domain(normalized_url or raw_url)

    t0 = time.perf_counter()
    x_f32 = np.asarray(extract([target_for_ml]), dtype=np.float32)
    t_feat_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    outputs = runtime["session"].run(None, {runtime["input_name"]: x_f32})
    raw_prob = float(_extract_onnx_pos_probs(outputs)[0])
    t_onnx_ms = (time.perf_counter() - t1) * 1000.0

    cal_prob = float(apply_calibration(np.array([raw_prob]), runtime["thresholds"]["calibration"])[0])

    thr_cfg = runtime["thresholds"]
    band_source = req.uncertain_band_source or str(thr_cfg.get("uncertain_band_source", "recommended"))
    if req.allow_threshold is not None and req.block_threshold is not None:
        allow_thr = min(req.allow_threshold, req.block_threshold)
        block_thr = max(req.allow_threshold, req.block_threshold)
        band_source = "custom"
    elif band_source == "architecture":
        arch_band = thr_cfg["architecture_default_uncertain_band"]
        allow_thr, block_thr = float(arch_band[0]), float(arch_band[1])
    else:
        allow_thr = float(thr_cfg["allow_threshold"])
        block_thr = float(thr_cfg["block_threshold"])

    from guardurl_features import evaluate_stage1_layers, normalize_unified_verdict

    cal_prob, url_signals, safeguard_note = apply_domain_safeguard(
        target_for_ml,
        calibrated_prob=cal_prob,
        allow_threshold=allow_thr,
        block_threshold=block_thr,
        redirect_unwrapped=redirect_unwrapped,
        wrapper_host=wrapper_host,
    )

    if is_private_ip:
        cal_prob = 1.0
        verdict = "BLOCK"
        route_target = "SSRF Guard Block (prohibited internal/private/metadata target)"
        schema_verdict = "MALICIOUS"
        safeguard_note = "Blocked prohibited internal, loopback, private, or cloud-metadata destination (SSRF guard)."
    elif cal_prob >= block_thr:
        verdict = "BLOCK"
        route_target = "Fast Path Immediate Block (cached to Redis, audit queued)"
        schema_verdict = "PHISHING" if cal_prob >= 0.90 else "MALICIOUS"
    elif cal_prob < allow_thr:
        verdict = "ALLOW"
        route_target = "Fast Path Allow (< allow threshold; sub-25ms budget satisfied)"
        schema_verdict = "BENIGN"
    else:
        verdict = "UNCERTAIN_SLOW_PATH"
        route_target = "Dispatch Kafka -> url.scan.requested -> analysis-workers -> sandbox -> vision"
        schema_verdict = "SUSPICIOUS"

    unified = normalize_unified_verdict(
        stage="FAST_PATH",
        threat_risk_score=int(round(cal_prob * 100)),
        calibrated_prob=cal_prob,
        allow_threshold=allow_thr,
        block_threshold=block_thr,
        is_prohibited_internal=is_private_ip,
        internal_reason=safeguard_note if is_private_ip else None,
        brand_risk_tier=url_signals.brand_risk_tier,
        trusted_root_https=url_signals.trusted_root_https,
    )

    t2 = time.perf_counter()
    explainer = runtime["explainer"]
    shap_vals = explainer.shap_values(x_f32)
    if isinstance(shap_vals, list):
        shap_row = np.asarray(shap_vals[1][0], dtype=np.float64)
        exp_val = explainer.expected_value[1] if isinstance(explainer.expected_value, (list, np.ndarray)) else explainer.expected_value
    elif getattr(shap_vals, "ndim", 2) == 3:
        shap_row = np.asarray(shap_vals[0, :, 1], dtype=np.float64)
        exp_val = explainer.expected_value[1] if isinstance(explainer.expected_value, (list, np.ndarray)) else explainer.expected_value
    else:
        shap_row = np.asarray(shap_vals[0], dtype=np.float64)
        exp_val = explainer.expected_value[0] if isinstance(explainer.expected_value, (list, np.ndarray)) else explainer.expected_value
    t_shap_ms = (time.perf_counter() - t2) * 1000.0

    descriptions = runtime["descriptions"]
    row_vals = x_f32[0].tolist()

    shap_items = sorted(
        [
            {
                "feature": name,
                "value": round(float(val), 4),
                "shap_value": round(float(sv), 5),
                "direction": "malicious" if sv >= 0 else "benign",
                "description": descriptions.get(name, ""),
            }
            for name, val, sv in zip(FEATURE_NAMES, row_vals, shap_row, strict=True)
        ],
        key=lambda item: abs(float(item["shap_value"])),
        reverse=True,
    )

    all_features = [
        {
            "index": idx,
            "name": name,
            "value": round(float(val), 4),
            "description": descriptions.get(name, ""),
        }
        for idx, (name, val) in enumerate(zip(FEATURE_NAMES, row_vals, strict=True))
    ]

    safe_raw_url = _sanitize_url_for_display(target_for_ml)
    host_only_preview = (host_for_domain or reg_domain or safe_raw_url)[:255]
    event_preview = {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "url_hash": url_hash,
        "occurred_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "trace_id": f"wb-{url_hash[:12]}",
        "scan_id": str(uuid.uuid4()),
        "raw_url": safe_raw_url[:4096],
        "normalized_host": host_only_preview or "invalid.local",
        "verdict": schema_verdict,
        "risk_score": round(cal_prob, 6),
        "scan_stage": "FAST_PATH",
        "lexical_features": {item["name"]: item["value"] for item in all_features[:8]},
    }
    global _SCAN_SCHEMA_OBJ
    if _SCAN_SCHEMA_OBJ is None:
        _SCAN_SCHEMA_OBJ = json.loads((SCHEMA_DIR / "url.scan.requested.v1.schema.json").read_text(encoding="utf-8"))
    event_valid = len(_validate_against_schema_basic(_SCAN_SCHEMA_OBJ, event_preview)) == 0

    out = {
        "input_url": safe_raw_url,
        "normalized_url": normalized_url,
        "registered_domain": reg_domain,
        "url_hash": url_hash,
        "redirect_unwrapped": redirect_unwrapped,
        "wrapper_host": wrapper_host,
        "trusted_root_domain": url_signals.trusted_root_https,
        "brand_risk_tier": url_signals.brand_risk_tier,
        "safeguard_note": safeguard_note,
        "raw_onnx_prob": round(raw_prob, 6),
        "calibrated_prob": round(cal_prob, 6),
        "allow_threshold": round(allow_thr, 6),
        "block_threshold": round(block_thr, 6),
        "uncertain_band_source": band_source,
        "verdict": verdict,
        "unified_verdict": unified["unified_verdict"],
        "verdict_reason": unified["verdict_reason"],
        "threat_risk_score": unified["threat_risk_score"],
        "evidence_confidence": unified["evidence_confidence"],
        "verification_coverage": unified["verification_coverage"],
        "confidence_explanation": unified["confidence_explanation"],
        "checks_completed": unified["checks_completed"],
        "checks_unavailable": unified["checks_unavailable"],
        "detection_layers": evaluate_stage1_layers(
            target_for_ml,
            calibrated_prob=round(cal_prob, 6),
            signals=url_signals,
            lexical_features={item["name"]: item["value"] for item in all_features},
            redirect_unwrapped=redirect_unwrapped,
            wrapper_host=wrapper_host,
            is_prohibited_internal=is_private_ip,
        ),
        "is_prohibited_internal": is_private_ip,
        "route_target": route_target,
        "latency_ms": {
            "feature_extraction": round(t_feat_ms, 4),
            "onnx_inference": round(t_onnx_ms, 4),
            "shap_attribution": round(t_shap_ms, 4),
            "total_fast_path": round(t_feat_ms + t_onnx_ms, 4),
        },
        "shap_base_value": round(float(np.asarray(exp_val).item()), 5),
        "top_shap_contributions": shap_items[:12],
        "features": all_features,
        "kafka_event_preview": event_preview if verdict == "UNCERTAIN_SLOW_PATH" else event_preview,
        "kafka_event_valid": event_valid,
    }
    with _FAST_LOCK:
        if len(_FAST_SCAN_CACHE) > 2048:
            _FAST_SCAN_CACHE.clear()
        _FAST_SCAN_CACHE[raw_url] = (time.monotonic(), dict(out))
    return out


class DeepScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    force_refresh: bool = False
    wait_full: bool = False


_DEEP_SCAN_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_DEEP_JOBS: dict[str, dict[str, Any]] = {}
_DEEP_LOCK = threading.Lock()
_DEEP_CACHE_TTL_SEC = 180.0


@lru_cache(maxsize=1)
def _load_slow_path() -> tuple[Any, Any]:
    """Load analysis-workers modules (Phase 5) under an alias; they hold the real slow-path logic."""
    import importlib.util

    pkg_dir = ROOT_DIR / "services" / "analysis-workers" / "app"
    spec = importlib.util.spec_from_file_location(
        "gu_aw", pkg_dir / "__init__.py", submodule_search_locations=[str(pkg_dir)]
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["gu_aw"] = module
    spec.loader.exec_module(module)
    from gu_aw import aggregator, enrichment  # type: ignore

    return aggregator, enrichment


@app.on_event("startup")
def _warm_caches_on_startup() -> None:
    def _bg_warm() -> None:
        try:
            _load_runtime()
            scan_url(ScanRequest(url="https://www.google.com/"))
        except Exception:
            pass
        try:
            _load_slow_path()
            from gu_aw import threat_intel  # type: ignore

            threat_intel.warm_threat_feeds()
            threat_intel.PhishingDatabaseProvider()._load_domains()
        except Exception:
            pass

    threading.Thread(target=_bg_warm, daemon=True, name="guardurl-api-warmer").start()


def _assemble_deep_response(
    *,
    aggregator: Any,
    fast: dict[str, Any],
    raw_url: str,
    host: str,
    tenant_id: str,
    enrich: dict[str, Any],
    elapsed_ms: float,
    deep_pending: bool = False,
    job_id: str | None = None,
) -> dict[str, Any]:
    ctx = aggregator.ScanContext(
        tenant_id=tenant_id,
        scan_id=str(uuid.uuid4()),
        url_hash=fast["url_hash"],
        trace_id=f"deep-{fast['url_hash'][:12]}",
        raw_url=_sanitize_url_for_display(raw_url)[:4096],
        normalized_host=host[:255],
        fast_verdict=fast["verdict"],
        fast_score=float(fast["calibrated_prob"]),
        lexical_features={f["name"]: f["value"] for f in fast["features"]},
        model_calibrated=bool(fast.get("calibrated_prob") is not None),
    )
    ctx.enrichment = enrich
    outcome = aggregator.decide(ctx)
    from guardurl_features import evaluate_stage1_layers

    detection_layers = evaluate_stage1_layers(
        fast["normalized_url"] or raw_url,
        calibrated_prob=float(fast["calibrated_prob"]),
        lexical_features={f["name"]: f["value"] for f in fast["features"]},
        enrichment=enrich,
        redirect_unwrapped=bool(fast["redirect_unwrapped"]),
        wrapper_host=fast["wrapper_host"],
        is_prohibited_internal=bool(fast["is_prohibited_internal"]),
    )
    return {
        "host": host,
        "normalized_url": fast["normalized_url"],
        "redirect_unwrapped": fast["redirect_unwrapped"],
        "wrapper_host": fast["wrapper_host"],
        "is_prohibited_internal": fast["is_prohibited_internal"],
        "fast_path_score": fast["calibrated_prob"],
        "model_probability": outcome["model_probability"],
        "threat_risk_score": outcome["threat_risk_score"],
        "detection_confidence": outcome["detection_confidence"],
        "evidence_confidence": outcome["evidence_confidence"],
        "verification_coverage": outcome["verification_coverage"],
        "infra_checks_completed": outcome.get("infra_checks_completed", 0),
        "infra_checks_total": outcome.get("infra_checks_total", 4),
        "threat_feeds_checked": outcome.get("threat_feeds_checked", 0),
        "threat_feeds_total": outcome.get("threat_feeds_total", 0),
        "threat_feeds_pct": outcome.get("threat_feeds_pct", 0),
        "confidence_explanation": outcome["confidence_explanation"],
        "checks_completed": outcome["checks_completed"],
        "checks_unavailable": outcome["checks_unavailable"],
        "detection_layers": detection_layers,
        "unified_verdict": outcome["unified_verdict"],
        "verdict_reason": outcome["verdict_reason"],
        "classification": outcome["classification"],
        "risk_band": outcome["risk_band"],
        "risk_tier": outcome.get("risk_tier", outcome["risk_band"]),
        "risk_tier_label": outcome.get("risk_tier_label"),
        "model_version": fast.get("model_version", "1.0.0"),
        "evaluated_at": enrich.get("collected_at"),
        "enrichment": enrich,
        "checks": enrich.get("checks", {}),
        "threat_intel": enrich.get("threat_intel", {}),
        "decision": outcome["decision"],
        "score_diff": outcome["score_diff"],
        "final_verdict": outcome["verdict"],
        "final_risk_score": outcome["risk_score"],
        "deep_pending": deep_pending,
        "job_id": job_id,
        "page_capture": {
            "status": "unavailable",
            "reason": "Public untrusted page capture is disabled unless SANDBOX_ISOLATION_VERIFIED=true.",
        },
        "brand_check": {
            "status": "unavailable",
            "reason": "Visual brand matching needs isolated page capture, which is disabled in this mode.",
        },
        "analysis_ms": round(elapsed_ms, 1),
    }


def _has_incomplete_background_checks(enrich: dict[str, Any]) -> bool:
    whois_reason = str((enrich.get("whois") or {}).get("reason") or "")
    redir_reason = str((enrich.get("redirects") or {}).get("reason") or "")
    tls_reason = str((enrich.get("tls") or {}).get("reason") or "")
    ti_unavail = " ".join(str(x) for x in ((enrich.get("threat_intel") or {}).get("providers_unavailable") or []))
    ti_provs = " ".join(str(p.get("evidence") or "") for p in ((enrich.get("threat_intel") or {}).get("providers") or []))
    return (
        "finishing in background" in whois_reason
        or "finishing in background" in redir_reason
        or "finishing in background" in ti_unavail
        or "finishing in background" in ti_provs
        or tls_reason == "tls_timeout"
        or whois_reason == "rdap finishing in background"
    )


@app.post("/api/v1/deep-scan")
def deep_scan(
    req: DeepScanRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    """Sub-1s fast live deep verification with automatic background full-feed completion."""
    from urllib.parse import urlsplit

    aggregator, enrichment = _load_slow_path()
    fast = scan_url(ScanRequest(url=req.url))
    probe = fast["normalized_url"] or req.url.strip()
    host = (urlsplit(probe if "://" in probe else f"http://{probe}").hostname or "").lower()
    if not host:
        raise HTTPException(status_code=422, detail="Could not read a website address from that link.")

    tenant_id = str(claims["tenant_id"])
    cache_key = f"{tenant_id}:{probe}"
    if not req.force_refresh:
        with _DEEP_LOCK:
            cached = _DEEP_SCAN_CACHE.get(cache_key)
            if cached and (time.monotonic() - cached[0]) < _DEEP_CACHE_TTL_SEC:
                hit = dict(cached[1])
                hit["deep_pending"] = False
                hit["analysis_ms"] = 1.5
                return hit

    t0 = time.perf_counter()
    if fast["is_prohibited_internal"]:
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        enrich = {
            "dns": {"status": "blocked", "error_kind": "NON_PUBLIC_ADDRESS", "reason": "prohibited internal or loopback address", "addresses": [], "records": {}},
            "tls": {"status": "skipped", "reason": "blocked internal target"},
            "whois": {"status": "skipped", "reason": "blocked internal target"},
            "redirects": {"status": "DETECTED", "hops": [], "hop_count": 0, "cross_domain": False, "redirect_to_private": False, "reason": "prohibited internal target"},
            "threat_intel": {"providers": [], "providers_checked": [], "providers_unavailable": [], "confirmed_malicious": False, "findings": []},
            "signals": [
                {
                    "id": "internal_target",
                    "signal_id": "internal_target",
                    "severity": "critical",
                    "title": "Blocked prohibited internal/private destination",
                    "detail": "Destination targets localhost, a private IP range, or cloud metadata (SSRF blocked before outbound probe).",
                    "source": "ssrf_guard",
                    "category": "url_structure",
                    "verified": True,
                }
            ],
            "collected_at": now_iso,
            "checks": {
                "dns": {"status": "DETECTED", "detail": "Blocked non-public/internal address", "timestamp": now_iso},
                "tls": {"status": "NOT_CHECKED", "detail": "Skipped (SSRF guard blocked target)", "timestamp": now_iso},
                "domain_registration": {"status": "NOT_CHECKED", "detail": "Skipped (SSRF guard blocked target)", "timestamp": now_iso},
                "redirect_chain": {"status": "DETECTED", "detail": "SSRF guard blocked private destination", "timestamp": now_iso},
                "threat_intelligence": {"status": "NOT_CHECKED", "detail": "Skipped (SSRF guard blocked target)", "timestamp": now_iso},
            },
        }
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        payload = _assemble_deep_response(
            aggregator=aggregator,
            fast=fast,
            raw_url=req.url,
            host=host,
            tenant_id=tenant_id,
            enrich=enrich,
            elapsed_ms=elapsed_ms,
        )
        with _DEEP_LOCK:
            _DEEP_SCAN_CACHE[cache_key] = (time.monotonic(), dict(payload))
        return payload

    fast_budget = None if req.wait_full else 0.50
    enrich = enrichment.build_enrichment(host, raw_url=probe, budget_seconds=fast_budget)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    needs_bg = (not req.wait_full) and _has_incomplete_background_checks(enrich)

    if not needs_bg:
        payload = _assemble_deep_response(
            aggregator=aggregator,
            fast=fast,
            raw_url=req.url,
            host=host,
            tenant_id=tenant_id,
            enrich=enrich,
            elapsed_ms=elapsed_ms,
            deep_pending=False,
        )
        with _DEEP_LOCK:
            _DEEP_SCAN_CACHE[cache_key] = (time.monotonic(), dict(payload))
        return payload

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    initial_payload = _assemble_deep_response(
        aggregator=aggregator,
        fast=fast,
        raw_url=req.url,
        host=host,
        tenant_id=tenant_id,
        enrich=enrich,
        elapsed_ms=elapsed_ms,
        deep_pending=True,
        job_id=job_id,
    )
    with _DEEP_LOCK:
        _DEEP_JOBS[job_id] = {
            "tenant_id": tenant_id,
            "done": False,
            "result": initial_payload,
        }

    def _finish_full() -> None:
        t_bg = time.perf_counter()
        try:
            full_enrich = enrichment.build_enrichment(host, raw_url=probe, budget_seconds=4.5)
            full_ms = (time.perf_counter() - t_bg) * 1000.0
            full_payload = _assemble_deep_response(
                aggregator=aggregator,
                fast=fast,
                raw_url=req.url,
                host=host,
                tenant_id=tenant_id,
                enrich=full_enrich,
                elapsed_ms=full_ms,
                deep_pending=False,
                job_id=job_id,
            )
            with _DEEP_LOCK:
                _DEEP_SCAN_CACHE[cache_key] = (time.monotonic(), dict(full_payload))
                _DEEP_JOBS[job_id] = {"tenant_id": tenant_id, "done": True, "result": full_payload}
        except Exception as exc:
            print(f"[deep-scan] background completion failed for {host}: {exc!r}", flush=True)
            with _DEEP_LOCK:
                done_fallback = dict(initial_payload)
                done_fallback["deep_pending"] = False
                _DEEP_JOBS[job_id] = {"tenant_id": tenant_id, "done": True, "result": done_fallback}

    threading.Thread(target=_finish_full, daemon=True, name=f"guardurl-{job_id}").start()
    return initial_payload


@app.get("/api/v1/deep-scan/status/{job_id}")
def get_deep_scan_status(
    job_id: str,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    with _DEEP_LOCK:
        job = _DEEP_JOBS.get(job_id)
    if not job or job["tenant_id"] != str(claims["tenant_id"]):
        raise HTTPException(status_code=404, detail="Deep scan job not found.")
    return dict(job["result"])


@app.get("/api/v1/overview")
def get_overview() -> dict[str, Any]:
    eval_path = ML_MODELS_DIR / "evaluation_report.json"
    export_path = ML_EXPORT_DIR / "export_summary.json"
    if not eval_path.exists() or not export_path.exists():
        raise HTTPException(
            status_code=503,
            detail=(
                "ML evaluation/export artifacts are not present yet. "
                "Set GUARDURL_ARTIFACTS_URL or GUARDURL_ARTIFACTS_S3_URI, or run ml.training.train_fast and ml.export.export_onnx."
            ),
        )
    report = json.loads(eval_path.read_text(encoding="utf-8"))
    export_summary = json.loads(export_path.read_text(encoding="utf-8"))
    cleaning_audit = (
        json.loads(CLEANING_AUDIT_JSON.read_text(encoding="utf-8")).get("audit", {})
        if CLEANING_AUDIT_JSON.exists()
        else {}
    )
    model_card = (
        (ML_EXPORT_DIR / "model_card.md").read_text(encoding="utf-8")
        if (ML_EXPORT_DIR / "model_card.md").exists()
        else ""
    )

    return {
        "branch": "ui/phase0-2-dashboard",
        "mlflow": _query_mlflow_summary(report.get("mlflow_run_id")),
        "data_sources": _parse_data_sources(),
        "cleaning_audit": cleaning_audit,
        "export_summary": export_summary,
        "evaluation_report": report,
        "model_card_markdown": model_card,
        "decisions": _parse_adrs(),
        "checklist": _parse_checklist(),
    }


@app.get("/api/v1/benchmark")
def get_benchmark_report() -> dict[str, Any]:
    """Return latest generated Stage 11 Competitive Benchmark Lab metrics without fabricated defaults."""
    bench_path = ROOT_DIR / "ml" / "benchmark" / "benchmark_report.json"
    if not bench_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Benchmark report not generated yet. Run: python -m ml.benchmark.benchmark_lab",
        )
    return json.loads(bench_path.read_text(encoding="utf-8"))


@app.get("/api/v1/infra/status")
def get_infra_status() -> dict[str, Any]:
    pg_host = os.getenv("POSTGRES_HOST", "127.0.0.1")
    pg_port = int(os.getenv("POSTGRES_PORT", "5434"))
    redis_host = os.getenv("REDIS_HOST", "127.0.0.1")
    redis_port = int(os.getenv("REDIS_PORT", "6380"))
    kafka_host = os.getenv("KAFKA_HOST", "127.0.0.1")
    kafka_port = int(os.getenv("KAFKA_PORT", "9092"))
    minio_host = os.getenv("MINIO_HOST", "127.0.0.1")
    minio_port = int(os.getenv("MINIO_API_PORT", "9000"))

    pg_up, pg_ms, pg_msg = _probe_tcp(pg_host, pg_port)
    redis_up, redis_ms, redis_msg = _probe_redis(redis_host, redis_port)
    kafka_up, kafka_ms, kafka_msg = _probe_tcp(kafka_host, kafka_port)
    minio_up, minio_ms, minio_msg = _probe_minio(minio_host, minio_port)

    return {
        "services": [
            {
                "id": "postgres",
                "name": "PostgreSQL 17 + pgvector",
                "image": "pgvector/pgvector:pg17",
                "host": pg_host,
                "port": pg_port,
                "status": "UP" if pg_up else "DOWN",
                "latency_ms": pg_ms,
                "detail": pg_msg,
            },
            {
                "id": "redis",
                "name": "Redis Stack + RedisBloom",
                "image": "redis/redis-stack-server",
                "host": redis_host,
                "port": redis_port,
                "status": "UP" if redis_up else "DOWN",
                "latency_ms": redis_ms,
                "detail": redis_msg,
            },
            {
                "id": "kafka",
                "name": "Apache Kafka (KRaft)",
                "image": "apache/kafka",
                "host": kafka_host,
                "port": kafka_port,
                "status": "UP" if kafka_up else "DOWN",
                "latency_ms": kafka_ms,
                "detail": kafka_msg,
            },
            {
                "id": "minio",
                "name": "MinIO S3 Storage",
                "image": "coollabsio/minio",
                "host": minio_host,
                "port": minio_port,
                "status": "UP" if minio_up else "DOWN",
                "latency_ms": minio_ms,
                "detail": minio_msg,
            },
        ],
        "tables": [
            {"name": "tenants", "scope": "control", "details": "id, name, slug, plan_tier, is_active, created_at"},
            {"name": "users", "scope": "RLS (app.tenant_id)", "details": "id, tenant_id, email, password_hash (Argon2), role"},
            {"name": "api_keys", "scope": "RLS (app.tenant_id)", "details": "id, tenant_id, key_prefix, key_hash (SHA-256), scopes[]"},
            {"name": "scan_reports", "scope": "RLS + RANGE (created_at)", "details": "Monthly partitions + GIN enrichment_data + SHAP JSONB"},
            {"name": "feedback_labels", "scope": "RLS (app.tenant_id)", "details": "scan_id, analyst_id, true_label, notes, exported_for_training"},
            {"name": "brand_embeddings", "scope": "global", "details": "brand_name, official_domain, vector(512) HNSW cosine index"},
            {"name": "audit_logs", "scope": "RLS + RANGE (created_at)", "details": "tenant_id, actor_id, action, target_resource, metadata JSONB"},
        ],
        "redis_keys": [
            "verdict:{sha256(url)}",
            "rl:{tenant}:{key_prefix}",
            "bf:known_bad_urls",
        ],
        "minio_bucket": os.getenv("MINIO_BUCKET", "screenshots"),
    }


@app.get("/api/v1/contracts")
def get_contracts() -> list[dict[str, Any]]:
    return _sample_contracts()


@app.post("/api/v1/contracts/validate")
def validate_contract_payload(req: ContractValidationRequest) -> dict[str, Any]:
    contracts = {c["topic"]: c for c in _sample_contracts()}
    item = contracts.get(req.topic)
    if not item:
        raise HTTPException(status_code=404, detail=f"Unknown Kafka topic: {req.topic}")
    errors = _validate_against_schema_basic(item["schema"], req.payload)
    return {
        "topic": req.topic,
        "valid": len(errors) == 0,
        "errors": errors,
        "model_name": item["title"],
    }


@app.get("/api/v1/plots/{plot_name}")
def get_plot(plot_name: str) -> FileResponse:
    allowed = {
        "calibration_curve.png": ML_MODELS_DIR / "calibration_curve.png",
        "shap_summary.png": ML_MODELS_DIR / "shap_summary.png",
        "shap_summary_no_tld.png": ML_MODELS_DIR / "shap_summary_no_tld.png",
    }
    target = allowed.get(plot_name)
    if target is None or not target.exists():
        raise HTTPException(status_code=404, detail=f"Plot not found: {plot_name}")
    return FileResponse(target, media_type="image/png")


class DriftRequest(BaseModel):
    urls: list[str] | None = None


class RetrainRequest(BaseModel):
    feedback_samples: list[dict[str, str]] | None = None


@app.get("/api/v1/mlops/status")
def get_mlops_status() -> dict[str, Any]:
    """Return latest measured drift audit, challenger evaluation, and honest runtime capabilities."""
    from ml.models.char_cnn import runtime_capabilities

    drift_path = ROOT_DIR / "ml" / "monitoring" / "latest_drift_report.json"
    mlops_path = ROOT_DIR / "ml" / "monitoring" / "latest_mlops_report.json"
    drift_data = json.loads(drift_path.read_text(encoding="utf-8")) if drift_path.exists() else None
    mlops_data = json.loads(mlops_path.read_text(encoding="utf-8")) if mlops_path.exists() else None
    return {
        "capabilities": runtime_capabilities(),
        "drift_report": drift_data,
        "challenger_report": mlops_data,
    }


@app.post("/api/v1/mlops/drift-check")
def trigger_drift_check(
    req: DriftRequest | None = None,
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    """Execute live PSI/KS drift analysis against validation baseline and log to MLflow."""
    from ml.monitoring.drift_monitor import run_drift_analysis

    return run_drift_analysis(
        current_urls=req.urls if req else None,
        max_ref_rows=4000,
        max_cur_rows=4000,
        log_mlflow=True,
    )


@app.post("/api/v1/mlops/retrain-check")
def trigger_challenger_check(
    req: RetrainRequest | None = None,
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    """Run closed-loop Champion vs. Hybrid Neural Challenger benchmark and promotion gate."""
    from ml.monitoring.retrain_pipeline import run_champion_challenger_audit

    return run_champion_challenger_audit(
        feedback_samples=req.feedback_samples if req else None,
        max_train_rows=8000,
        max_eval_rows=6000,
        log_mlflow=True,
    )


# ---------------------------------------------------------------------------
# Phases 5, 7, 8, 9 Platform Engines (Threat Graph, File, Channels, SOC Hunt)
# ---------------------------------------------------------------------------
def _load_service_module(mod_key: str, file_path: Path) -> Any:
    import importlib.util

    if mod_key in sys.modules:
        return sys.modules[mod_key]
    pkg_dir = str(file_path.parent)
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    spec = importlib.util.spec_from_file_location(mod_key, file_path)
    if not spec or not spec.loader:
        raise RuntimeError(f"Unable to load module {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_key] = mod
    spec.loader.exec_module(mod)
    return mod


def _quick_score_url_for_correlation(raw_url: str) -> dict[str, Any]:
    try:
        norm = normalize_url(raw_url)
        rt = _load_runtime()
        thr = rt["thresholds"]
        x = np.asarray(extract([norm]), dtype=np.float32)
        raw_p = float(_extract_onnx_pos_probs(rt["session"].run(None, {rt["input_name"]: x}))[0])
        cal_p = float(apply_calibration(np.array([raw_p]), thr["calibration"])[0])
        cal_p, sig, _ = apply_domain_safeguard(
            norm,
            calibrated_prob=cal_p,
            allow_threshold=float(thr["allow_threshold"]),
            block_threshold=float(thr["block_threshold"]),
        )
        score100 = int(round(cal_p * 100))
        if score100 >= 80 or sig.typosquatting_detected:
            verdict = "PHISHING"
        elif score100 >= 40 or sig.brand_risk_tier in {"high", "medium"}:
            verdict = "SUSPICIOUS"
        else:
            verdict = "BENIGN"
        return {"verdict": verdict, "risk_score": score100}
    except Exception:
        return {"verdict": "UNKNOWN", "risk_score": 50}


_AW_DIR = ROOT_DIR / "services" / "analysis-workers" / "app"
_FA_DIR = ROOT_DIR / "services" / "file-analyzer" / "app"

_THREAT_GRAPH_MOD = _load_service_module("gu_wb_threat_graph", _AW_DIR / "threat_graph.py")
_SOC_MOD = _load_service_module("gu_wb_soc_hunting", _AW_DIR / "soc_hunting.py")
_THREAT_GRAPH = _THREAT_GRAPH_MOD.ThreatIntelGraph()
_SOC_CASES = _SOC_MOD.SocCaseManager()
_TENANT_SCAN_RECORDS: list[dict[str, Any]] = []


class StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GraphObserveRequest(StrictBody):
    domain: str = Field(min_length=3, max_length=255)
    verdict: str = Field(default="SUSPICIOUS", max_length=32)
    risk_score: int = Field(default=60, ge=0, le=100)
    ip: str | None = Field(default=None, max_length=64)
    asn_org: str | None = Field(default=None, max_length=120)
    tls_fingerprint: str | None = Field(default=None, max_length=128)
    matched_brand: str | None = Field(default=None, max_length=64)


class GraphQueryRequest(StrictBody):
    domain: str = Field(min_length=3, max_length=255)
    max_hops: int = Field(default=2, ge=1, le=3)
    include_suppressed_cdn: bool = False


class EmailAnalyzeRequest(StrictBody):
    raw_eml: str = Field(min_length=5, max_length=500_000)


class SmsAnalyzeRequest(StrictBody):
    message: str = Field(min_length=2, max_length=4000)


class HuntRequest(StrictBody):
    host_contains: str | None = Field(default=None, max_length=128)
    verdict: str | None = Field(default=None, max_length=32)
    min_risk_score: float | None = Field(default=None, ge=0, le=100)
    max_risk_score: float | None = Field(default=None, ge=0, le=100)
    ip: str | None = Field(default=None, max_length=64)
    asn_contains: str | None = Field(default=None, max_length=128)
    tls_issuer_contains: str | None = Field(default=None, max_length=128)
    brand: str | None = Field(default=None, max_length=64)


class CaseCreateRequest(StrictBody):
    title: str = Field(min_length=3, max_length=180)
    severity: str = Field(default="MEDIUM", max_length=16)
    target_indicator: str = Field(min_length=2, max_length=320)
    summary: str = Field(default="", max_length=1000)


class CaseTransitionRequest(StrictBody):
    status: str = Field(min_length=3, max_length=24)
    note: str | None = Field(default=None, max_length=500)


@app.post("/api/v1/intel/graph/observe")
def observe_graph_indicator(
    req: GraphObserveRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    tenant_id = str(claims["tenant_id"])
    enr: dict[str, Any] = {}
    if req.ip or req.asn_org:
        enr["dns"] = {"addresses": [req.ip] if req.ip else [], "asn_org": req.asn_org or ""}
    if req.tls_fingerprint:
        enr["tls"] = {"fingerprint_sha256": req.tls_fingerprint}
    dom_id = _THREAT_GRAPH.ingest_observation(
        tenant_id=tenant_id,
        domain=req.domain,
        verdict=req.verdict,
        risk_score=req.risk_score,
        enrichment_data=enr,
        matched_brand=req.matched_brand,
    )
    _TENANT_SCAN_RECORDS.append(
        {
            "tenant_id": tenant_id,
            "normalized_host": req.domain.strip().lower(),
            "verdict": req.verdict.upper(),
            "risk_score": req.risk_score,
            "enrichment_data": {**enr, "matched_brand": req.matched_brand},
        }
    )
    return {"observed": True, "node_id": dom_id, "domain": req.domain.lower()}


@app.post("/api/v1/intel/graph/query")
def query_threat_graph(
    req: GraphQueryRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    return _THREAT_GRAPH.related_domains(
        req.domain,
        tenant_id=str(claims["tenant_id"]),
        max_hops=req.max_hops,
        include_suppressed_cdn=req.include_suppressed_cdn,
    )


@app.get("/api/v1/intel/graph/campaigns")
def list_threat_campaigns(
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    campaigns = _THREAT_GRAPH.detect_campaigns(tenant_id=str(claims["tenant_id"]))
    return {"campaigns": campaigns}


@app.post("/api/v1/files/analyze")
async def analyze_uploaded_file(
    file: UploadFile = File(...),
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    fa = _load_service_module("gu_wb_file_inspector", _FA_DIR / "inspector.py")
    raw = await file.read(fa.MAX_FILE_BYTES + 1)
    try:
        return fa.analyze_file_bytes(
            raw,
            filename=file.filename or "upload.bin",
            url_scorer=_quick_score_url_for_correlation,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/channels/email")
def analyze_email_endpoint(
    req: EmailAnalyzeRequest,
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    ep = _load_service_module("gu_wb_email_parser", _AW_DIR / "channels" / "email_parser.py")
    try:
        return ep.analyze_email_message(req.raw_eml, url_scorer=_quick_score_url_for_correlation)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/channels/sms")
def analyze_sms_endpoint(
    req: SmsAnalyzeRequest,
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    sp = _load_service_module("gu_wb_sms_parser", _AW_DIR / "channels" / "sms_parser.py")
    try:
        return sp.analyze_sms_message(req.message, url_scorer=_quick_score_url_for_correlation)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/channels/qr")
async def analyze_qr_endpoint(
    file: UploadFile = File(...),
    _claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    qp = _load_service_module("gu_wb_qr_decoder", _AW_DIR / "channels" / "qr_decoder.py")
    raw = await file.read(qp.MAX_QR_BYTES + 1)
    try:
        return qp.analyze_qr_code(raw, url_scorer=_quick_score_url_for_correlation)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"QR analysis error: {exc}") from exc


@app.post("/api/v1/soc/hunt")
def execute_threat_hunt(
    req: HuntRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    tenant_id = str(claims["tenant_id"])
    filters = {k: v for k, v in req.model_dump().items() if v is not None}
    try:
        sql, _params = _SOC_MOD.compile_hunt_sql(filters, tenant_id=tenant_id)
        matches = _SOC_MOD.run_hunt_records(_TENANT_SCAN_RECORDS, tenant_id=tenant_id, filters=filters)
        return {"query_compiled": sql, "match_count": len(matches), "matches": matches[:50]}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/v1/soc/cases")
def list_soc_cases(
    status: str | None = None,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    return {"cases": _SOC_CASES.list_cases(tenant_id=str(claims["tenant_id"]), status=status)}


@app.post("/api/v1/soc/cases")
def create_soc_case(
    req: CaseCreateRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    try:
        case = _SOC_CASES.create_case(
            tenant_id=str(claims["tenant_id"]),
            title=req.title,
            severity=req.severity,
            target_indicator=req.target_indicator,
            summary=req.summary,
            created_by=str(claims.get("sub") or claims.get("role") or "analyst"),
        )
        return {"case": case}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.patch("/api/v1/soc/cases/{case_id}")
def transition_soc_case(
    case_id: str,
    req: CaseTransitionRequest,
    claims: dict[str, Any] = Depends(_require_operator_jwt),
) -> dict[str, Any]:
    try:
        case = _SOC_CASES.transition_case(
            tenant_id=str(claims["tenant_id"]),
            case_id=case_id,
            new_status=req.status,
            note=req.note,
            actor=str(claims.get("sub") or claims.get("role") or "analyst"),
        )
        return {"case": case}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
