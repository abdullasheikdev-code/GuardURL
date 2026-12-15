"""Environment-driven settings for GuardURL inference-service."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[3]
load_dotenv(ROOT_DIR / ".env", override=False)

_DEFAULT_PLACEHOLDER_JWT = "replace-with-local-dev-jwt-secret-placeholder"  # noqa: S105


class Settings(BaseSettings):
    """Validated runtime configuration for Phase 3 fast-path inference."""

    model_config = SettingsConfigDict(env_prefix="", extra="ignore")

    guardurl_env: Literal["local", "staging", "production"] = Field(
        default="local", alias="GUARDURL_ENV"
    )
    service_name: str = "inference-service"
    host: str = Field(default="127.0.0.1", alias="INFERENCE_HOST")
    port: int = Field(default=8001, alias="INFERENCE_PORT")
    workers: int = Field(default=1, alias="INFERENCE_WORKERS")

    # Security & JWT
    jwt_secret: str = Field(default=_DEFAULT_PLACEHOLDER_JWT, alias="JWT_SECRET")
    jwt_issuer: str = Field(default="guardurl-auth", alias="JWT_ISSUER")
    jwt_audience: str = Field(default="guardurl-api", alias="JWT_AUDIENCE")
    jwt_ttl_seconds: int = Field(default=3600, alias="JWT_TTL_SECONDS")
    allow_demo_auth: bool = Field(default=True, alias="INFERENCE_ALLOW_DEMO_AUTH")
    cors_origins_raw: str = Field(
        default="http://127.0.0.1:3000,http://localhost:3000",
        alias="CORS_ORIGINS",
    )

    # Model artifacts
    onnx_model_path: Path = Field(
        default=ROOT_DIR / "ml" / "export" / "model.onnx",
        alias="ONNX_MODEL_PATH",
    )
    thresholds_path: Path = Field(
        default=ROOT_DIR / "ml" / "export" / "thresholds.json",
        alias="THRESHOLDS_PATH",
    )
    export_summary_path: Path = Field(
        default=ROOT_DIR / "ml" / "export" / "export_summary.json",
        alias="EXPORT_SUMMARY_PATH",
    )
    default_uncertain_band_source: Literal["recommended", "architecture"] = Field(
        default="recommended",
        alias="INFERENCE_UNCERTAIN_BAND_SOURCE",
    )

    # Redis Stack (cache, rate limit, RedisBloom)
    redis_host: str = Field(default="127.0.0.1", alias="REDIS_HOST")
    redis_port: int = Field(default=6380, alias="REDIS_PORT")
    redis_password: str = Field(default="", alias="REDIS_PASSWORD")
    redis_url_raw: str | None = Field(default=None, alias="REDIS_URL")
    redis_socket_timeout_ms: int = Field(default=80, alias="INFERENCE_REDIS_TIMEOUT_MS")
    redis_connect_timeout_ms: int = Field(default=200, alias="INFERENCE_REDIS_CONNECT_MS")
    redis_required: bool = Field(default=False, alias="INFERENCE_REDIS_REQUIRED")

    # Risk-tiered verdict TTLs (seconds)
    cache_ttl_allow_seconds: int = Field(default=3600, alias="CACHE_TTL_ALLOW_SECONDS")
    cache_ttl_uncertain_seconds: int = Field(default=120, alias="CACHE_TTL_UNCERTAIN_SECONDS")
    cache_ttl_block_seconds: int = Field(default=86400, alias="CACHE_TTL_BLOCK_SECONDS")
    bloom_filter_key: str = "bf:known_bad_urls"

    # Kafka KRaft slow-path dispatch
    kafka_bootstrap: str = Field(default="127.0.0.1:9092", alias="KAFKA_BOOTSTRAP")
    kafka_slow_path_enabled: bool = Field(default=True, alias="KAFKA_SLOW_PATH_ENABLED")
    kafka_topic_requested: str = "url.scan.requested"
    kafka_topic_dlq: str = "url.scan.requested.dlq"

    # PostgreSQL auth verification (for SHA-256 API keys & Argon2 user logins)
    postgres_host: str = Field(default="127.0.0.1", alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5434, alias="POSTGRES_PORT")
    postgres_db: str = Field(default="guardurl", alias="POSTGRES_DB")
    postgres_user: str = Field(default="guardurl_admin", alias="POSTGRES_USER")
    postgres_password: str = Field(default="", alias="POSTGRES_PASSWORD")

    # Default rate limits when using signed dev/demo sessions
    default_rate_limit_rpm: int = Field(default=600, alias="DEFAULT_RATE_LIMIT_RPM")

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @property
    def redis_url(self) -> str:
        if os.getenv("REDIS_HOST") or os.getenv("REDIS_PORT") or os.getenv("REDIS_PASSWORD"):
            auth = f":{self.redis_password}@" if self.redis_password else ""
            return f"redis://{auth}{self.redis_host}:{self.redis_port}/0"
        if self.redis_url_raw:
            return self.redis_url_raw
        auth = f":{self.redis_password}@" if self.redis_password else ""
        return f"redis://{auth}{self.redis_host}:{self.redis_port}/0"

    def validate_security_posture(self) -> None:
        """Fail fast in non-local environments when security config is unsafe."""
        if self.guardurl_env == "production":
            if len(self.jwt_secret) < 32 or self.jwt_secret == _DEFAULT_PLACEHOLDER_JWT:
                raise RuntimeError(
                    "JWT_SECRET must be at least 32 characters and non-placeholder in production."
                )
            if self.allow_demo_auth:
                raise RuntimeError("INFERENCE_ALLOW_DEMO_AUTH must be false in production.")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings instance."""
    return Settings()
