"""Zero-trust authentication, multi-tenant isolation, RBAC, and Redis sliding-window rate limiter."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Literal

import jwt
import psycopg2
import redis.asyncio as aioredis
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, Header, HTTPException, Request, status
from redis.exceptions import RedisError

from .config import Settings, get_settings

Role = Literal["ADMIN", "ANALYST", "VIEWER"]

ROLE_DEFAULT_SCOPES: dict[Role, tuple[str, ...]] = {
    "ADMIN": (
        "scan:read",
        "scan:write",
        "policy:read",
        "policy:write",
        "admin:model",
        "admin:bloom",
    ),
    "ANALYST": ("scan:read", "scan:write", "policy:read", "policy:write"),
    "VIEWER": ("scan:read", "policy:read"),
}

def _plan_rate_limit_rpm(plan_tier: str | None) -> int:
    normalized = (plan_tier or "pro").strip().lower()
    if normalized == "enterprise":
        return 5000
    if normalized == "pro":
        return 600
    return 60


_DEMO_PROFILES: dict[str, dict[str, Any]] = {
    "soc_analyst": {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "tenant_slug": "demo-soc",
        "actor_id": "analyst@demo-soc.guardurl.local",
        "role": "ANALYST",
        "key_prefix": "demo_soc_anl",
        "rate_limit_rpm": 5000,
    },
    "soc_admin": {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "tenant_slug": "demo-soc",
        "actor_id": "admin@demo-soc.guardurl.local",
        "role": "ADMIN",
        "key_prefix": "demo_soc_adm",
        "rate_limit_rpm": 5000,
    },
    "tenant_b_viewer": {
        "tenant_id": "22222222-2222-4222-8222-222222222222",
        "tenant_slug": "acme-fintech",
        "actor_id": "viewer@acme-fintech.guardurl.local",
        "role": "VIEWER",
        "key_prefix": "demo_acme_vw",
        "rate_limit_rpm": 600,
    },
}

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local reset_ms = window_ms
  if #oldest >= 2 then
    reset_ms = math.max(1000, window_ms - (now_ms - tonumber(oldest[2])))
  end
  return {0, count, reset_ms}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, count + 1, window_ms}
"""


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified tenant and RBAC principal resolved solely from JWT or SHA-256 API key."""

    tenant_id: str
    tenant_slug: str
    actor_id: str
    role: Role
    scopes: frozenset[str]
    key_prefix: str
    rate_limit_rpm: int
    auth_method: Literal["jwt", "api_key"]


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result of sliding-window quota enforcement."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    retry_after_seconds: int
    backend: Literal["redis", "memory_fallback"]


def hash_api_key(raw_key: str) -> str:
    """Compute SHA-256 hex digest matching api_keys.key_hash in PostgreSQL."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def mint_jwt_token(
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    actor_id: str,
    role: Role,
    scopes: list[str] | tuple[str, ...],
    key_prefix: str,
    rate_limit_rpm: int,
    ttl_seconds: int | None = None,
) -> tuple[str, int]:
    """Sign an HS256 JWT bearing verified tenant_id, role, scopes, and rate limit quota."""
    now = int(time.time())
    exp = now + int(ttl_seconds or settings.jwt_ttl_seconds)
    payload = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": actor_id,
        "iat": now,
        "exp": exp,
        "jti": uuid.uuid4().hex,
        "tenant_id": str(uuid.UUID(tenant_id)),
        "tenant_slug": tenant_slug,
        "role": role,
        "scopes": list(scopes),
        "key_prefix": key_prefix,
        "rate_limit_rpm": int(rate_limit_rpm),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, exp


def verify_jwt_token(token: str, settings: Settings) -> AuthContext:
    """Decode and strictly verify HS256 JWT claims."""
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "sub", "tenant_id", "role"]},
        )
        tenant_uuid = str(uuid.UUID(str(claims["tenant_id"])))
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    role_val = str(claims["role"]).upper()
    if role_val not in {"ADMIN", "ANALYST", "VIEWER"}:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token contains unsupported RBAC role",
            headers={"WWW-Authenticate": "Bearer"},
        )
    role_typed: Role = role_val  # type: ignore[assignment]
    raw_scopes = claims.get("scopes")
    if isinstance(raw_scopes, list) and raw_scopes:
        scopes = frozenset(str(s) for s in raw_scopes)
    else:
        scopes = frozenset(ROLE_DEFAULT_SCOPES[role_typed])

    return AuthContext(
        tenant_id=tenant_uuid,
        tenant_slug=str(claims.get("tenant_slug") or tenant_uuid[:8]),
        actor_id=str(claims["sub"]),
        role=role_typed,
        scopes=scopes,
        key_prefix=str(claims.get("key_prefix") or "jwt"),
        rate_limit_rpm=max(1, int(claims.get("rate_limit_rpm") or settings.default_rate_limit_rpm)),
        auth_method="jwt",
    )


def _lookup_api_key_pg(key_hash: str, settings: Settings) -> AuthContext | None:
    if not settings.postgres_password:
        return None
    conn = psycopg2.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        dbname=settings.postgres_db,
        user=settings.postgres_user,
        password=settings.postgres_password,
        connect_timeout=2,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT k.tenant_id::text, t.slug, k.key_prefix, k.scopes, k.rate_limit_rpm
                FROM api_keys k
                JOIN tenants t ON t.id = k.tenant_id
                WHERE k.key_hash = %s
                  AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > now())
                  AND t.is_active = true
                LIMIT 1;
                """,
                (key_hash,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            tenant_id, tenant_slug, key_prefix, scopes_arr, rpm = row
            scopes = frozenset(str(s) for s in (scopes_arr or ("scan:read", "scan:write")))
            return AuthContext(
                tenant_id=str(tenant_id),
                tenant_slug=str(tenant_slug),
                actor_id=f"apikey:{key_prefix}",
                role="ANALYST",
                scopes=scopes,
                key_prefix=str(key_prefix),
                rate_limit_rpm=int(rpm),
                auth_method="api_key",
            )
    finally:
        conn.close()


def _authenticate_user_pg(email: str, password: str, settings: Settings) -> AuthContext | None:
    if not settings.postgres_password:
        return None
    conn = psycopg2.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        dbname=settings.postgres_db,
        user=settings.postgres_user,
        password=settings.postgres_password,
        connect_timeout=2,
    )
    ph = PasswordHasher()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id::text, u.tenant_id::text, t.slug, t.plan_tier, u.password_hash, u.role
                FROM users u
                JOIN tenants t ON t.id = u.tenant_id
                WHERE lower(u.email) = lower(%s)
                  AND t.is_active = true
                  AND u.password_hash IS NOT NULL
                LIMIT 1;
                """,
                (email.strip(),),
            )
            row = cur.fetchone()
            if row is None:
                return None
            user_id, tenant_id, tenant_slug, plan_tier, pw_hash, role_str = row
            try:
                ph.verify(str(pw_hash), password)
            except VerifyMismatchError:
                return None
            role_typed: Role = role_str if role_str in ROLE_DEFAULT_SCOPES else "VIEWER"  # type: ignore[assignment]
            return AuthContext(
                tenant_id=str(tenant_id),
                tenant_slug=str(tenant_slug),
                actor_id=f"user:{user_id}",
                role=role_typed,
                scopes=frozenset(ROLE_DEFAULT_SCOPES[role_typed]),
                key_prefix=f"usr_{str(user_id)[:8]}",
                rate_limit_rpm=_plan_rate_limit_rpm(str(plan_tier)),
                auth_method="jwt",
            )
    finally:
        conn.close()


async def resolve_api_key_auth(
    *,
    raw_key: str,
    settings: Settings,
    redis_client: aioredis.Redis | None,
) -> AuthContext:
    """Resolve an X-API-Key header via SHA-256 lookup against Redis cache and Postgres."""
    if not raw_key or len(raw_key) < 16 or len(raw_key) > 256:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key format")
    key_hash = hash_api_key(raw_key)
    cache_key = f"auth:apikey:{key_hash}"

    if redis_client is not None:
        try:
            cached = await redis_client.get(cache_key)
            if isinstance(cached, str) and cached:
                data = json.loads(cached)
                if data.get("invalid"):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid or revoked API key",
                    )
                return AuthContext(
                    tenant_id=str(data["tenant_id"]),
                    tenant_slug=str(data["tenant_slug"]),
                    actor_id=str(data["actor_id"]),
                    role="ANALYST",
                    scopes=frozenset(str(s) for s in data["scopes"]),
                    key_prefix=str(data["key_prefix"]),
                    rate_limit_rpm=int(data["rate_limit_rpm"]),
                    auth_method="api_key",
                )
        except (RedisError, json.JSONDecodeError, KeyError, OSError):
            pass

    try:
        ctx = await asyncio.to_thread(_lookup_api_key_pg, key_hash, settings)
    except psycopg2.Error as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API key verification store unavailable",
        ) from exc

    if ctx is None:
        if redis_client is not None:
            try:
                await redis_client.setex(cache_key, 10, json.dumps({"invalid": True}))
            except (RedisError, OSError):
                pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or revoked API key",
        )

    if redis_client is not None:
        try:
            await redis_client.setex(
                cache_key,
                60,
                json.dumps(
                    {
                        "tenant_id": ctx.tenant_id,
                        "tenant_slug": ctx.tenant_slug,
                        "actor_id": ctx.actor_id,
                        "scopes": sorted(ctx.scopes),
                        "key_prefix": ctx.key_prefix,
                        "rate_limit_rpm": ctx.rate_limit_rpm,
                    }
                ),
            )
        except (RedisError, OSError):
            pass
    return ctx


async def authenticate_email_password(
    *, email: str, password: str, settings: Settings
) -> AuthContext | None:
    """Authenticate a Postgres user with Argon2 password verification."""
    try:
        return await asyncio.to_thread(_authenticate_user_pg, email, password, settings)
    except psycopg2.Error:
        return None


def build_demo_session(profile_name: str, settings: Settings) -> tuple[AuthContext, str, int]:
    """Mint a signed HS256 JWT for local interactive SOC evaluation when enabled."""
    if not settings.allow_demo_auth:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo session minting is disabled in this environment",
        )
    profile = _DEMO_PROFILES.get(profile_name)
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown demo profile '{profile_name}'",
        )
    role_typed: Role = profile["role"]
    scopes = ROLE_DEFAULT_SCOPES[role_typed]
    token, exp = mint_jwt_token(
        settings=settings,
        tenant_id=str(profile["tenant_id"]),
        tenant_slug=str(profile["tenant_slug"]),
        actor_id=str(profile["actor_id"]),
        role=role_typed,
        scopes=scopes,
        key_prefix=str(profile["key_prefix"]),
        rate_limit_rpm=int(profile["rate_limit_rpm"]),
    )
    ctx = AuthContext(
        tenant_id=str(profile["tenant_id"]),
        tenant_slug=str(profile["tenant_slug"]),
        actor_id=str(profile["actor_id"]),
        role=role_typed,
        scopes=frozenset(scopes),
        key_prefix=str(profile["key_prefix"]),
        rate_limit_rpm=int(profile["rate_limit_rpm"]),
        auth_method="jwt",
    )
    return ctx, token, exp


class SlidingWindowRateLimiter:
    """Per-tenant sliding-window rate limiter keyed as rl:{tenant}:{key_prefix}."""

    def __init__(
        self,
        redis_client: aioredis.Redis | None = None,
        window_ms: int = 60_000,
        circuit_checker: Any = None,
        on_redis_error: Any = None,
    ) -> None:
        self._redis = redis_client
        self._window_ms = window_ms
        self._circuit_checker = circuit_checker
        self._on_redis_error = on_redis_error
        self._memory_windows: dict[str, deque[int]] = defaultdict(deque)

    async def check_and_consume(self, auth: AuthContext) -> RateLimitDecision:
        key = f"rl:{auth.tenant_id}:{auth.key_prefix}"
        limit = max(1, auth.rate_limit_rpm)
        now_ms = int(time.time() * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex[:8]}"

        circuit_open = bool(self._circuit_checker()) if self._circuit_checker is not None else False
        if self._redis is not None and not circuit_open:
            try:
                allowed_i, count_i, reset_ms_i = await self._redis.eval(
                    _SLIDING_WINDOW_LUA,
                    1,
                    key,
                    now_ms,
                    self._window_ms,
                    limit,
                    member,
                )
                allowed = bool(int(allowed_i))
                count = int(count_i)
                reset_s = max(1, int(math.ceil(int(reset_ms_i) / 1000.0)))
                remaining = max(0, limit - count)
                return RateLimitDecision(
                    allowed=allowed,
                    limit=limit,
                    remaining=remaining,
                    reset_seconds=reset_s,
                    retry_after_seconds=reset_s if not allowed else 0,
                    backend="redis",
                )
            except (RedisError, OSError, ValueError):
                if self._on_redis_error is not None:
                    self._on_redis_error()

        # In-memory fallback sliding window
        dq = self._memory_windows[key]
        cutoff = now_ms - self._window_ms
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            oldest = dq[0]
            reset_s = max(1, int(math.ceil((self._window_ms - (now_ms - oldest)) / 1000.0)))
            return RateLimitDecision(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_seconds=reset_s,
                retry_after_seconds=reset_s,
                backend="memory_fallback",
            )
        dq.append(now_ms)
        return RateLimitDecision(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - len(dq)),
            reset_seconds=max(1, self._window_ms // 1000),
            retry_after_seconds=0,
            backend="memory_fallback",
        )


def resolve_request_settings(request: Request) -> Settings:
    """Resolve app-scoped settings override cleanly before falling back to cached env settings."""
    app_settings: Settings | None = getattr(request.app.state, "settings", None)
    return app_settings if app_settings is not None else get_settings()


async def get_current_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> AuthContext:
    """Authenticate every protected request from Bearer JWT or X-API-Key header only."""
    settings = resolve_request_settings(request)
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header must use Bearer <jwt>",
                headers={"WWW-Authenticate": "Bearer"},
            )
        ctx = verify_jwt_token(token.strip(), settings)
    elif x_api_key:
        cache = getattr(request.app.state, "cache", None)
        redis_client = cache.client if cache is not None else None
        ctx = await resolve_api_key_auth(
            raw_key=x_api_key.strip(),
            settings=settings,
            redis_client=redis_client,
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing credentials (provide Authorization: Bearer <jwt> or X-API-Key)",
            headers={"WWW-Authenticate": "Bearer"},
        )

    request.state.auth = ctx
    return ctx


async def enforce_rate_limit(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
) -> AuthContext:
    """Enforce per-tenant sliding-window RPM limit and attach rate-limit state to request."""
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "rate_limiter", None)
    if limiter is not None:
        decision = await limiter.check_and_consume(auth)
        request.state.rate_limit = decision
        if not decision.allowed:
            metrics = getattr(request.app.state, "metrics", None)
            if metrics is not None:
                metrics.record_rate_limit_reject(auth.tenant_id)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tenant sliding-window rate limit exceeded",
                headers={
                    "Retry-After": str(decision.retry_after_seconds),
                    "X-RateLimit-Limit": str(decision.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(decision.reset_seconds),
                },
            )
    return auth


def require_scopes(*required: str):
    """Build a FastAPI RBAC dependency ensuring the principal holds all required scopes."""

    async def _dependency(auth: AuthContext = Depends(enforce_rate_limit)) -> AuthContext:  # noqa: B008
        missing = [s for s in required if s not in auth.scopes]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions; missing scope(s): {', '.join(missing)}",
            )
        return auth

    return _dependency


def require_role(required_role: Role):
    """Build a FastAPI RBAC dependency enforcing an exact role (e.g. ADMIN)."""

    async def _dependency(auth: AuthContext = Depends(enforce_rate_limit)) -> AuthContext:  # noqa: B008
        if auth.role != required_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {required_role} role",
            )
        return auth

    return _dependency
