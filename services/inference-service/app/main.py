"""GuardURL Phase 3 Fast-Path Inference Service (<25ms p99 ONNX + Redis Stack + Kafka)."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.datastructures import MutableHeaders
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .cache import CacheTier, PolicyAction, RedisFastPathCache, apply_tenant_policy_override
from .config import Settings, get_settings
from .logging_json import configure_json_logging, sanitize_url_for_log, set_log_context
from .metrics import FastPathMetrics, TelemetryEventRecord
from .model import FastPathModelEngine, FastVerdict, classify_score
from .normalize import canonicalize_url
from .producer import SlowPathKafkaProducer
from .security import (
    AuthContext,
    ROLE_DEFAULT_SCOPES,
    SlidingWindowRateLimiter,
    authenticate_email_password,
    build_demo_session,
    enforce_rate_limit,
    mint_jwt_token,
    require_role,
    require_scopes,
    resolve_api_key_auth,
    resolve_request_settings,
)


class _StrictModel(BaseModel):
    """Reject unknown request fields (including client-forged tenant_id payloads)."""

    model_config = ConfigDict(extra="forbid")


class ScanRequest(_StrictModel):
    """Single URL scan payload (`tenant_id` is forbidden in body; resolved from auth token)."""

    url: str = Field(min_length=1, max_length=4096)
    allow_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    block_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    uncertain_band_source: Literal["recommended", "architecture", "custom"] | None = None
    include_features: bool = True


class BatchScanRequest(_StrictModel):
    """Batch URL scan payload up to 128 URLs."""

    urls: list[str] = Field(min_length=1, max_length=128)
    allow_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    block_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    uncertain_band_source: Literal["recommended", "architecture", "custom"] | None = None


class AuthSessionRequest(_StrictModel):
    """Authentication exchange payload supporting API key, Argon2 password, or dev demo."""

    api_key: str | None = Field(default=None, min_length=16, max_length=256)
    email: str | None = Field(default=None, min_length=3, max_length=255)
    password: str | None = Field(default=None, min_length=1, max_length=256)
    demo_profile: Literal["soc_analyst", "soc_admin", "tenant_b_viewer"] | None = None


class TenantPolicyUpsertRequest(_StrictModel):
    """Tenant-scoped allow/block policy entry (ADR-007 post-lookup override)."""

    target_type: Literal["host", "url_hash"]
    target_value: str = Field(min_length=1, max_length=512)
    action: PolicyAction


class BloomAddRequest(_StrictModel):
    """Admin-only payload to add a confirmed malicious URL into bf:known_bad_urls."""

    url: str = Field(min_length=1, max_length=4096)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    settings.validate_security_posture()
    logger = configure_json_logging()

    engine = FastPathModelEngine(
        onnx_path=settings.onnx_model_path,
        thresholds_path=settings.thresholds_path,
        export_summary_path=settings.export_summary_path,
        default_band_source=settings.default_uncertain_band_source,
    )
    loaded = engine.load_or_reload()

    cache = RedisFastPathCache(
        redis_url=settings.redis_url,
        bloom_key=settings.bloom_filter_key,
        socket_timeout_ms=settings.redis_socket_timeout_ms,
        connect_timeout_ms=settings.redis_connect_timeout_ms,
        ttl_allow=settings.cache_ttl_allow_seconds,
        ttl_uncertain=settings.cache_ttl_uncertain_seconds,
        ttl_block=settings.cache_ttl_block_seconds,
    )
    redis_ok, bloom_ok = await cache.ping_status()
    if settings.redis_required and not redis_ok:
        raise RuntimeError("Redis Stack is required but unreachable during startup")

    rate_limiter = SlidingWindowRateLimiter(
        redis_client=cache.client,
        circuit_checker=cache.is_circuit_open,
        on_redis_error=cache.trip_circuit,
    )
    producer = SlowPathKafkaProducer(
        bootstrap_servers=settings.kafka_bootstrap,
        topic=settings.kafka_topic_requested,
        dlq_topic=settings.kafka_topic_dlq,
        enabled=settings.kafka_slow_path_enabled,
        logger=logger,
    )
    producer.start()

    metrics = FastPathMetrics()

    app.state.logger = logger
    app.state.engine = engine
    app.state.cache = cache
    app.state.rate_limiter = rate_limiter
    app.state.producer = producer
    app.state.metrics = metrics

    logger.info(
        "GuardURL inference-service started",
        extra={
            "extra_fields": {
                "model_version": loaded.model_version,
                "feature_version": loaded.feature_version,
                "redis_reachable": redis_ok,
                "bloom_available": bloom_ok,
                "kafka_enabled": settings.kafka_slow_path_enabled,
            }
        },
    )
    try:
        yield
    finally:
        await producer.stop()
        await cache.close()


class SecurityHeadersMiddleware:
    """Zero-allocation pure ASGI middleware injecting security, trace, and rate-limit headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        conn = HTTPConnection(scope)
        trace_id = conn.headers.get("X-Trace-Id") or f"tr-{uuid.uuid4().hex[:12]}"
        state = scope.setdefault("state", {})
        state["trace_id"] = trace_id
        set_log_context(trace_id=trace_id, tenant_id="-", scan_id="-")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cache-Control"] = "no-store"
                headers["X-Request-ID"] = trace_id
                headers["X-Trace-Id"] = trace_id

                rate_decision = state.get("rate_limit")
                if rate_decision is not None:
                    headers["X-RateLimit-Limit"] = str(rate_decision.limit)
                    headers["X-RateLimit-Remaining"] = str(rate_decision.remaining)
                    headers["X-RateLimit-Reset"] = str(rate_decision.reset_seconds)

                cache_hdr = state.get("cache_tier")
                if cache_hdr:
                    headers["X-GuardURL-Cache"] = str(cache_hdr)
            await send(message)

        await self.app(scope, receive, send_wrapper)


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Application factory supporting clean test configuration overrides."""
    settings = settings_override or get_settings()
    app = FastAPI(
        title="GuardURL Fast-Path Inference Service",
        version=__version__,
        description=(
            "Phase 3 zero-trust fast-path scoring (<25ms p99) with RedisBloom, global "
            "verdict caching (ADR-007), ONNX Runtime + Platt calibration, and async Kafka dispatch."
        ),
        lifespan=lifespan,
    )
    app.state.settings = settings

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Trace-Id"],
        expose_headers=[
            "X-Request-ID",
            "X-Trace-Id",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "X-GuardURL-Cache",
        ],
    )

    @app.get("/healthz", tags=["Health"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "inference-service", "version": __version__}

    @app.get("/readyz", tags=["Health"])
    async def readyz(request: Request, response: Response) -> dict[str, Any]:
        engine: FastPathModelEngine = request.app.state.engine
        cache: RedisFastPathCache = request.app.state.cache
        producer: SlowPathKafkaProducer = request.app.state.producer
        cfg: Settings = request.app.state.settings

        redis_ok, bloom_ok = await cache.ping_status()
        model_ok = engine.is_loaded
        ready = model_ok and (redis_ok or not cfg.redis_required)
        if not ready:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        art = engine.artifacts if model_ok else None
        return {
            "ready": ready,
            "model_loaded": model_ok,
            "model_version": art.model_version if art else None,
            "feature_version": art.feature_version if art else None,
            "redis_reachable": redis_ok,
            "bloom_available": bloom_ok,
            "kafka_ready": producer.is_ready,
            "kafka_stats": {
                "queued": producer.queued_count,
                "delivered": producer.delivered_count,
                "dlq": producer.dlq_count,
            },
        }

    @app.get("/metrics", tags=["Observability"])
    async def metrics_endpoint(request: Request) -> Response:
        metrics: FastPathMetrics = request.app.state.metrics
        return Response(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/v1/auth/session", tags=["Authentication"])
    async def create_auth_session(
        body: AuthSessionRequest,
        request: Request,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Exchange X-API-Key, Argon2 credentials, or enabled demo profile for a signed JWT."""
        cfg = resolve_request_settings(request)
        cache: RedisFastPathCache = request.app.state.cache
        raw_api_key = x_api_key or body.api_key
        if raw_api_key:
            ctx = await resolve_api_key_auth(
                raw_key=raw_api_key.strip(),
                settings=cfg,
                redis_client=cache.client,
            )
            token, exp = mint_jwt_token(
                settings=cfg,
                tenant_id=ctx.tenant_id,
                tenant_slug=ctx.tenant_slug,
                actor_id=ctx.actor_id,
                role=ctx.role,
                scopes=sorted(ctx.scopes),
                key_prefix=ctx.key_prefix,
                rate_limit_rpm=ctx.rate_limit_rpm,
            )
        elif body.email and body.password:
            user_ctx = await authenticate_email_password(
                email=body.email,
                password=body.password,
                settings=cfg,
            )
            if user_ctx is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid email or password",
                )
            ctx = user_ctx
            token, exp = mint_jwt_token(
                settings=cfg,
                tenant_id=ctx.tenant_id,
                tenant_slug=ctx.tenant_slug,
                actor_id=ctx.actor_id,
                role=ctx.role,
                scopes=sorted(ctx.scopes),
                key_prefix=ctx.key_prefix,
                rate_limit_rpm=ctx.rate_limit_rpm,
            )
        elif body.demo_profile:
            ctx, token, exp = build_demo_session(body.demo_profile, cfg)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide X-API-Key, email+password, or enabled demo_profile",
            )

        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_at_epoch": exp,
            "principal": {
                "tenant_id": ctx.tenant_id,
                "tenant_slug": ctx.tenant_slug,
                "actor_id": ctx.actor_id,
                "role": ctx.role,
                "scopes": sorted(ctx.scopes),
                "rate_limit_rpm": ctx.rate_limit_rpm,
            },
        }

    @app.get("/v1/auth/me", tags=["Authentication"])
    async def whoami(auth: AuthContext = Depends(enforce_rate_limit)) -> dict[str, Any]:  # noqa: B008
        return {
            "tenant_id": auth.tenant_id,
            "tenant_slug": auth.tenant_slug,
            "actor_id": auth.actor_id,
            "role": auth.role,
            "scopes": sorted(auth.scopes),
            "key_prefix": auth.key_prefix,
            "rate_limit_rpm": auth.rate_limit_rpm,
            "auth_method": auth.auth_method,
            "role_defaults": {k: list(v) for k, v in ROLE_DEFAULT_SCOPES.items()},
        }

    @app.post("/v1/scan", tags=["Fast Path"])
    async def scan_url(
        body: ScanRequest,
        request: Request,
        auth: AuthContext = Depends(require_scopes("scan:write")),  # noqa: B008
    ) -> dict[str, Any]:
        t_start = time.perf_counter()
        scan_id = str(uuid.uuid4())
        trace_id = str(getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:12]}"))
        set_log_context(trace_id=trace_id, tenant_id=auth.tenant_id, scan_id=scan_id)

        try:
            norm = canonicalize_url(body.url)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        engine: FastPathModelEngine = request.app.state.engine
        cache: RedisFastPathCache = request.app.state.cache
        producer: SlowPathKafkaProducer = request.app.state.producer
        metrics: FastPathMetrics = request.app.state.metrics
        logger = request.app.state.logger

        try:
            allow_thr, block_thr = engine.resolve_thresholds(
                band_source=body.uncertain_band_source,
                allow_override=body.allow_threshold,
                block_override=body.block_threshold,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        lookup = await cache.pipeline_lookup(
            tenant_id=auth.tenant_id,
            normalized_url=norm.normalized_url,
            normalized_host=norm.normalized_host,
            url_hash=norm.url_hash,
        )

        cache_tier: CacheTier
        feature_ms = 0.0
        onnx_ms = 0.0
        lexical_features: dict[str, float] = {}
        raw_prob: float
        cal_prob: float
        base_verdict: FastVerdict

        trusted_root_domain = False
        brand_risk_tier = "none"
        safeguard_note: str | None = None

        if norm.is_private_ip:
            cache_tier = "SSRF_GUARD"
            raw_prob = 1.0
            cal_prob = 1.0
            base_verdict = "BLOCK"
            safeguard_note = (
                "Blocked prohibited internal, loopback, private, or cloud-metadata destination (SSRF guard)."
            )
        elif lookup.bloom_hit:
            cache_tier = "BLOOM_HIT"
            raw_prob = 0.9999
            cal_prob = 0.9999
            base_verdict = "BLOCK"
        elif lookup.cached_verdict is not None:
            from guardurl_features import apply_domain_safeguard

            cache_tier = "REDIS_HIT"
            raw_prob = float(lookup.cached_verdict.get("raw_onnx_prob", 0.0))
            cal_prob = float(lookup.cached_verdict.get("calibrated_prob", 0.0))
            cal_prob, sig, safeguard_note = apply_domain_safeguard(
                norm.normalized_url,
                calibrated_prob=cal_prob,
                allow_threshold=allow_thr,
                block_threshold=block_thr,
                redirect_unwrapped=norm.redirect_unwrapped,
                wrapper_host=norm.wrapper_host,
            )
            trusted_root_domain = sig.trusted_root_https
            brand_risk_tier = sig.brand_risk_tier
            lexical_features = dict(lookup.cached_verdict.get("lexical_features") or {})
            base_verdict, _, _ = classify_score(cal_prob, allow_thr, block_thr)
        else:
            cache_tier = "ONNX_COMPUTE"
            score = engine.score_single(
                norm.normalized_url,
                band_source=body.uncertain_band_source,
                allow_override=body.allow_threshold,
                block_override=body.block_threshold,
                redirect_unwrapped=norm.redirect_unwrapped,
                wrapper_host=norm.wrapper_host,
            )
            raw_prob = score.raw_onnx_prob
            cal_prob = score.calibrated_prob
            base_verdict = score.base_verdict
            lexical_features = score.lexical_features
            feature_ms = score.feature_extract_ms
            onnx_ms = score.onnx_ms
            trusted_root_domain = score.trusted_root_domain
            brand_risk_tier = score.brand_risk_tier
            safeguard_note = score.safeguard_note
            if lookup.redis_available:
                await cache.write_global_verdict(
                    url_hash=norm.url_hash,
                    normalized_host=norm.normalized_host,
                    base_verdict=base_verdict,
                    calibrated_prob=cal_prob,
                    raw_onnx_prob=raw_prob,
                    model_version=engine.artifacts.model_version,
                    lexical_features=lexical_features,
                )

        if norm.is_private_ip:
            effective_verdict = "BLOCK"
            kafka_verdict = "MALICIOUS"
            policy_override = "SSRF_BLOCK"
        else:
            effective_verdict, kafka_verdict, policy_override = apply_tenant_policy_override(
                global_verdict=base_verdict,
                tenant_action=lookup.tenant_policy_action,
            )

        from guardurl_features import evaluate_stage1_layers, normalize_unified_verdict

        unified = normalize_unified_verdict(
            stage="FAST_PATH",
            threat_risk_score=int(round(cal_prob * 100)),
            calibrated_prob=cal_prob,
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            is_prohibited_internal=norm.is_private_ip,
            internal_reason=safeguard_note if norm.is_private_ip else None,
            bloom_hit=lookup.bloom_hit,
            policy_override=policy_override,
            brand_risk_tier=brand_risk_tier,
            trusted_root_https=trusted_root_domain,
        )
        detection_layers = evaluate_stage1_layers(
            norm.normalized_url,
            calibrated_prob=cal_prob,
            lexical_features=lexical_features,
            redirect_unwrapped=norm.redirect_unwrapped,
            wrapper_host=norm.wrapper_host,
            is_prohibited_internal=norm.is_private_ip,
        )

        should_dispatch = (
            not norm.is_private_ip
            and policy_override != "TENANT_ALLOWLIST"
            and (effective_verdict == "UNCERTAIN_SLOW_PATH" or cache_tier == "ONNX_COMPUTE")
        )
        t_kafka_0 = time.perf_counter()
        if should_dispatch:
            dispatch = producer.enqueue_scan_requested(
                tenant_id=auth.tenant_id,
                scan_id=scan_id,
                trace_id=trace_id,
                raw_url=norm.normalized_url,
                normalized_host=norm.normalized_host,
                url_hash=norm.url_hash,
                verdict=kafka_verdict,
                risk_score=cal_prob,
                lexical_features=lexical_features,
            )
        else:
            dispatch = None
        kafka_ms = round((time.perf_counter() - t_kafka_0) * 1000.0, 4)
        total_ms = round((time.perf_counter() - t_start) * 1000.0, 4)

        rate_decision = getattr(request.state, "rate_limit", None)
        remaining = rate_decision.remaining if rate_decision is not None else auth.rate_limit_rpm
        request.state.cache_tier = (
            cache_tier if lookup.redis_available else f"{cache_tier}_DEGRADED_REDIS"
        )

        metrics.record_scan(
            TelemetryEventRecord(
                scan_id=scan_id,
                trace_id=trace_id,
                timestamp_epoch=round(time.time(), 3),
                tenant_id=auth.tenant_id,
                tenant_slug=auth.tenant_slug,
                normalized_host=norm.normalized_host,
                url_hash=norm.url_hash,
                cache_tier=cache_tier,
                verdict=effective_verdict,
                policy_override=policy_override,
                calibrated_prob=cal_prob,
                latency_ms=total_ms,
                kafka_dispatched=bool(dispatch and dispatch.dispatched),
                rate_limit_remaining=remaining,
            )
        )

        logger.info(
            "Fast-path URL scan evaluated",
            extra={
                "extra_fields": {
                    "url_hash": norm.url_hash,
                    "normalized_host": norm.normalized_host,
                    "redacted_url": sanitize_url_for_log(norm.normalized_url),
                    "cache_tier": cache_tier,
                    "verdict": effective_verdict,
                    "policy_override": policy_override,
                    "latency_ms": total_ms,
                    "kafka_dispatched": bool(dispatch and dispatch.dispatched),
                }
            },
        )

        return {
            "scan_id": scan_id,
            "trace_id": trace_id,
            "tenant_id": auth.tenant_id,
            "tenant_slug": auth.tenant_slug,
            "normalized_url": norm.normalized_url,
            "normalized_host": norm.normalized_host,
            "url_hash": norm.url_hash,
            "redirect_unwrapped": norm.redirect_unwrapped,
            "wrapper_host": norm.wrapper_host,
            "trusted_root_domain": trusted_root_domain,
            "brand_risk_tier": brand_risk_tier,
            "safeguard_note": safeguard_note,
            "verdict": effective_verdict,
            "global_verdict": base_verdict,
            "unified_verdict": unified["unified_verdict"],
            "verdict_reason": unified["verdict_reason"],
            "threat_risk_score": unified["threat_risk_score"],
            "risk_tier": unified["risk_tier"],
            "risk_tier_label": unified["risk_tier_label"],
            "evidence_confidence": unified["evidence_confidence"],
            "verification_coverage": unified["verification_coverage"],
            "confidence_explanation": unified["confidence_explanation"],
            "checks_completed": unified["checks_completed"],
            "checks_unavailable": unified["checks_unavailable"],
            "detection_layers": detection_layers,
            "is_prohibited_internal": norm.is_private_ip,
            "policy_override": policy_override,
            "policy_match": lookup.tenant_policy_match,
            "cache_tier": cache_tier,
            "redis_available": lookup.redis_available,
            "bloom_hit": lookup.bloom_hit,
            "raw_onnx_prob": raw_prob,
            "calibrated_prob": cal_prob,
            "allow_threshold": allow_thr,
            "block_threshold": block_thr,
            "model_version": engine.artifacts.model_version,
            "feature_version": engine.artifacts.feature_version,
            "latency_ms": {
                "redis_pipeline": lookup.lookup_ms,
                "feature_extraction": feature_ms,
                "onnx_inference": onnx_ms,
                "kafka_enqueue": kafka_ms,
                "total": total_ms,
            },
            "slow_path_dispatch": {
                "dispatched": bool(dispatch and dispatch.dispatched),
                "reason": (
                    "UNCERTAIN_BAND"
                    if effective_verdict == "UNCERTAIN_SLOW_PATH"
                    else ("CACHE_MISS" if dispatch is not None else "FAST_PATH_FINAL")
                ),
                "topic": dispatch.topic if dispatch else None,
                "event_id": dispatch.event_id if dispatch else None,
                "kafka_key": f"{auth.tenant_id}:{norm.url_hash}" if dispatch else None,
                "error": dispatch.error if dispatch else None,
                "event_preview": dispatch.event_preview if dispatch else None,
            },
            "lexical_features": lexical_features if body.include_features else None,
        }

    @app.post("/v1/scan/batch", tags=["Fast Path"])
    async def scan_batch(
        body: BatchScanRequest,
        request: Request,
        auth: AuthContext = Depends(require_scopes("scan:write")),  # noqa: B008
    ) -> dict[str, Any]:
        t_start = time.perf_counter()
        engine: FastPathModelEngine = request.app.state.engine
        valid_pairs: list[tuple[int, str, Any]] = []
        errors: list[dict[str, Any]] = []
        for idx, raw_url in enumerate(body.urls):
            try:
                norm = canonicalize_url(raw_url)
                valid_pairs.append((idx, raw_url, norm))
            except ValueError as exc:
                errors.append({"index": idx, "error": str(exc)})

        items: list[dict[str, Any]] = []
        if valid_pairs:
            scores, _, _ = engine.score_batch(
                [norm.normalized_url for _, _, norm in valid_pairs],
                band_source=body.uncertain_band_source,
                allow_override=body.allow_threshold,
                block_override=body.block_threshold,
                redirect_flags=[
                    (norm.redirect_unwrapped, norm.wrapper_host) for _, _, norm in valid_pairs
                ],
            )
            for (idx, _, norm), score in zip(valid_pairs, scores, strict=True):
                items.append(
                    {
                        "index": idx,
                        "normalized_url": norm.normalized_url,
                        "normalized_host": norm.normalized_host,
                        "url_hash": norm.url_hash,
                        "redirect_unwrapped": norm.redirect_unwrapped,
                        "wrapper_host": norm.wrapper_host,
                        "trusted_root_domain": score.trusted_root_domain,
                        "brand_risk_tier": score.brand_risk_tier,
                        "verdict": score.base_verdict,
                        "calibrated_prob": score.calibrated_prob,
                        "raw_onnx_prob": score.raw_onnx_prob,
                    }
                )
        return {
            "tenant_id": auth.tenant_id,
            "count": len(items),
            "errors": errors,
            "results": items,
            "total_ms": round((time.perf_counter() - t_start) * 1000.0, 4),
        }

    @app.get("/v1/policy/lists", tags=["Tenant Policy"])
    async def get_tenant_policies(
        request: Request,
        auth: AuthContext = Depends(require_scopes("policy:read")),  # noqa: B008
    ) -> dict[str, Any]:
        cache: RedisFastPathCache = request.app.state.cache
        entries = await cache.list_tenant_policies(auth.tenant_id)
        return {
            "tenant_id": auth.tenant_id,
            "tenant_slug": auth.tenant_slug,
            "entries": [
                {"field": k, "action": v}
                for k, v in entries.items()
            ],
        }

    @app.post("/v1/policy/lists", tags=["Tenant Policy"])
    async def upsert_tenant_policy(
        body: TenantPolicyUpsertRequest,
        request: Request,
        auth: AuthContext = Depends(require_scopes("policy:write")),  # noqa: B008
    ) -> dict[str, Any]:
        cache: RedisFastPathCache = request.app.state.cache
        target_val = body.target_value.strip().lower()
        if body.target_type == "url_hash" and len(target_val) != 64:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="url_hash must be a 64-character SHA-256 hex digest",
            )
        field = await cache.upsert_tenant_policy(
            tenant_id=auth.tenant_id,
            target_type=body.target_type,
            target_value=target_val,
            action=body.action,
        )
        return {
            "tenant_id": auth.tenant_id,
            "field": field,
            "action": body.action,
            "status": "saved",
        }

    @app.delete("/v1/policy/lists/{field_key}", tags=["Tenant Policy"])
    async def remove_tenant_policy(
        field_key: str,
        request: Request,
        auth: AuthContext = Depends(require_scopes("policy:write")),  # noqa: B008
    ) -> dict[str, Any]:
        cache: RedisFastPathCache = request.app.state.cache
        removed = await cache.delete_tenant_policy(tenant_id=auth.tenant_id, field_key=field_key)
        return {"tenant_id": auth.tenant_id, "field": field_key, "removed": removed}

    @app.post("/v1/admin/bloom", tags=["Admin"])
    async def add_known_bad_bloom(
        body: BloomAddRequest,
        request: Request,
        auth: AuthContext = Depends(require_role("ADMIN")),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            norm = canonicalize_url(body.url)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc
        cache: RedisFastPathCache = request.app.state.cache
        added = await cache.add_known_bad_bloom(norm.normalized_url)
        return {
            "added": added,
            "normalized_url": norm.normalized_url,
            "url_hash": norm.url_hash,
            "actor_id": auth.actor_id,
        }

    @app.post("/v1/admin/model/reload", tags=["Admin"])
    async def reload_model(
        request: Request,
        auth: AuthContext = Depends(require_role("ADMIN")),  # noqa: B008
    ) -> dict[str, Any]:
        engine: FastPathModelEngine = request.app.state.engine
        loaded = engine.load_or_reload()
        return {
            "reloaded": True,
            "model_version": loaded.model_version,
            "feature_version": loaded.feature_version,
            "loaded_at_epoch": loaded.loaded_at_epoch,
            "actor_id": auth.actor_id,
        }

    @app.get("/v1/telemetry/fastpath", tags=["Observability"])
    async def get_fastpath_telemetry(
        request: Request,
        limit: int = 30,
        auth: AuthContext = Depends(require_scopes("scan:read")),  # noqa: B008
    ) -> dict[str, Any]:
        metrics: FastPathMetrics = request.app.state.metrics
        cache: RedisFastPathCache = request.app.state.cache
        producer: SlowPathKafkaProducer = request.app.state.producer
        redis_ok, bloom_ok = await cache.ping_status()
        snap = metrics.snapshot_for_tenant(auth.tenant_id, limit=min(max(limit, 1), 100))
        snap["dependencies"] = {
            "redis_reachable": redis_ok,
            "bloom_available": bloom_ok,
            "kafka_ready": producer.is_ready,
            "kafka_queued": producer.queued_count,
            "kafka_delivered": producer.delivered_count,
            "kafka_dlq": producer.dlq_count,
        }
        snap["principal"] = {
            "tenant_id": auth.tenant_id,
            "tenant_slug": auth.tenant_slug,
            "role": auth.role,
        }
        return snap

    @app.get("/v1/telemetry/stream", tags=["Observability"])
    async def stream_fastpath_events(
        request: Request,
        auth: AuthContext = Depends(require_scopes("scan:read")),  # noqa: B008
    ) -> StreamingResponse:
        metrics: FastPathMetrics = request.app.state.metrics

        async def event_generator() -> AsyncIterator[str]:
            queue = metrics.subscribe()
            try:
                yield f"data: {json.dumps({'type': 'connected', 'tenant_id': auth.tenant_id})}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=10.0)
                    except TimeoutError:
                        yield ": heartbeat\n\n"
                        continue
                    if event.get("tenant_id") == auth.tenant_id:
                        yield f"data: {json.dumps(event)}\n\n"
            finally:
                metrics.unsubscribe(queue)

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    return app


app = create_app()
