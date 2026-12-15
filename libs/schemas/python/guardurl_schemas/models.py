"""Pydantic v2 models mirroring libs/schemas/jsonschema/*.v1.schema.json."""

from __future__ import annotations

import json
import math
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from jsonschema import Draft202012Validator, FormatChecker
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    field_validator,
)

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "jsonschema"

UUID_REGEX = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
SHA256_HEX_REGEX = r"^[a-f0-9]{64}$"
SEMVER_V1_REGEX = r"^1\.\d+\.\d+$"
UTC_ISO_REGEX = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|\+00:00)$"


def _reject_bool_number(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean is not valid for numeric field")
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise ValueError("NaN and Infinity are not valid JSON numbers")
    return value


def _reject_bool_int(value: Any) -> Any:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Integer value required (booleans and floats are not accepted)")
    return value


def _validate_utc_iso(value: str) -> str:
    # Ensure calendar validity on Python 3.10+ (replace Z with +00:00 for fromisoformat)
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("Timestamp must be UTC (Z or +00:00)")
    return value


UuidStr = Annotated[StrictStr, Field(pattern=UUID_REGEX)]
Sha256HexStr = Annotated[StrictStr, Field(pattern=SHA256_HEX_REGEX)]
SchemaVersionV1 = Annotated[StrictStr, Field(pattern=SEMVER_V1_REGEX)]
UtcTimestampStr = Annotated[StrictStr, Field(pattern=UTC_ISO_REGEX)]
StrictNumber = Annotated[float, BeforeValidator(_reject_bool_number)]
StrictInteger = Annotated[int, BeforeValidator(_reject_bool_int)]

VerdictType = Literal["BENIGN", "SUSPICIOUS", "PHISHING", "MALICIOUS", "UNKNOWN"]
FeedbackLabelType = Literal["BENIGN", "PHISHING", "MALICIOUS"]
ScanStage = Literal["FAST_PATH", "ENRICHMENT", "SANDBOX", "FINAL"]
SourceTopic = Literal[
    "url.scan.requested",
    "url.enrichment.completed",
    "url.sandbox.completed",
    "url.vision.completed",
    "url.verdict.final",
    "feedback.labels",
]


class EventEnvelope(BaseModel):
    """Shared envelope required on every GuardURL Kafka event."""

    model_config = ConfigDict(extra="forbid")

    schema_version: SchemaVersionV1
    event_id: UuidStr
    tenant_id: UuidStr
    url_hash: Sha256HexStr
    occurred_at: UtcTimestampStr
    trace_id: StrictStr = Field(min_length=1, max_length=128)

    @field_validator("occurred_at")
    @classmethod
    def _check_occurred_at_iso(cls, value: str) -> str:
        return _validate_utc_iso(value)


class UrlScanRequestedEvent(EventEnvelope):
    """Event emitted to url.scan.requested for slow-path enrichment."""

    scan_id: UuidStr
    raw_url: StrictStr = Field(min_length=1, max_length=4096)
    normalized_host: StrictStr = Field(min_length=1, max_length=255)
    verdict: VerdictType
    risk_score: StrictNumber = Field(ge=0.0, le=1.0)
    scan_stage: Literal["FAST_PATH"]
    lexical_features: dict[str, Any]


class UrlEnrichmentCompletedEvent(EventEnvelope):
    """Event emitted to url.enrichment.completed after WHOIS/TLS/DNS and SHAP."""

    scan_id: UuidStr
    raw_url: StrictStr = Field(min_length=1, max_length=4096)
    normalized_host: StrictStr = Field(min_length=1, max_length=255)
    scan_stage: Literal["ENRICHMENT"]
    enrichment_data: dict[str, Any]
    shap_explanation: dict[str, Any]


class UrlSandboxCompletedEvent(EventEnvelope):
    """Event emitted to url.sandbox.completed after Playwright capture."""

    scan_id: UuidStr
    raw_url: StrictStr = Field(min_length=1, max_length=4096)
    normalized_host: StrictStr = Field(min_length=1, max_length=255)
    scan_stage: Literal["SANDBOX"]
    screenshot_s3_key: StrictStr | None = Field(min_length=1, max_length=1024)
    dom_s3_key: StrictStr | None = Field(min_length=1, max_length=1024)
    http_status: StrictInteger | None = Field(ge=100, le=599)


class UrlVisionCompletedEvent(EventEnvelope):
    """Event emitted to url.vision.completed after screenshot brand matching (Phase 5)."""

    scan_id: UuidStr
    raw_url: StrictStr = Field(min_length=1, max_length=4096)
    normalized_host: StrictStr = Field(min_length=1, max_length=255)
    matched_brand: StrictStr | None = Field(min_length=1, max_length=255)
    official_domain: StrictStr | None = Field(min_length=1, max_length=255)
    similarity: StrictNumber | None = Field(ge=-1.0, le=1.0)
    is_official_domain: StrictBool


class UrlVerdictFinalEvent(EventEnvelope):
    """Event emitted to url.verdict.final for realtime push and Postgres writer."""

    scan_id: UuidStr
    raw_url: StrictStr = Field(min_length=1, max_length=4096)
    normalized_host: StrictStr = Field(min_length=1, max_length=255)
    verdict: VerdictType
    risk_score: StrictNumber = Field(ge=0.0, le=1.0)
    scan_stage: Literal["FINAL"]
    lexical_features: dict[str, Any]
    enrichment_data: dict[str, Any]
    shap_explanation: dict[str, Any]
    screenshot_s3_key: StrictStr | None = Field(min_length=1, max_length=1024)
    matched_brand: StrictStr | None = Field(min_length=1, max_length=255)


class FeedbackLabelsEvent(EventEnvelope):
    """Event emitted to feedback.labels when an analyst records ground truth."""

    feedback_id: UuidStr
    scan_id: UuidStr
    analyst_id: UuidStr
    true_label: FeedbackLabelType
    notes: StrictStr | None = Field(max_length=4000)
    exported_for_training: StrictBool


class DlqEnvelopeEvent(EventEnvelope):
    """Dead-letter queue envelope published to *.dlq topics."""

    source_topic: SourceTopic
    original_payload: dict[str, Any]
    error: StrictStr = Field(min_length=1, max_length=4096)
    attempt_count: StrictInteger = Field(ge=1)
    failed_at: UtcTimestampStr

    @field_validator("failed_at")
    @classmethod
    def _check_failed_at_iso(cls, value: str) -> str:
        return _validate_utc_iso(value)


TOPIC_SCHEMA_MAP: dict[str, str] = {
    "url.scan.requested": "url.scan.requested.v1.schema.json",
    "url.enrichment.completed": "url.enrichment.completed.v1.schema.json",
    "url.sandbox.completed": "url.sandbox.completed.v1.schema.json",
    "url.vision.completed": "url.vision.completed.v1.schema.json",
    "url.verdict.final": "url.verdict.final.v1.schema.json",
    "feedback.labels": "feedback.labels.v1.schema.json",
    "url.scan.requested.dlq": "dlq.envelope.v1.schema.json",
    "url.enrichment.completed.dlq": "dlq.envelope.v1.schema.json",
    "url.sandbox.completed.dlq": "dlq.envelope.v1.schema.json",
    "url.vision.completed.dlq": "dlq.envelope.v1.schema.json",
    "url.verdict.final.dlq": "dlq.envelope.v1.schema.json",
    "feedback.labels.dlq": "dlq.envelope.v1.schema.json",
}

TOPIC_MODEL_MAP: dict[str, type[EventEnvelope]] = {
    "url.scan.requested": UrlScanRequestedEvent,
    "url.enrichment.completed": UrlEnrichmentCompletedEvent,
    "url.sandbox.completed": UrlSandboxCompletedEvent,
    "url.vision.completed": UrlVisionCompletedEvent,
    "url.verdict.final": UrlVerdictFinalEvent,
    "feedback.labels": FeedbackLabelsEvent,
    "url.scan.requested.dlq": DlqEnvelopeEvent,
    "url.enrichment.completed.dlq": DlqEnvelopeEvent,
    "url.sandbox.completed.dlq": DlqEnvelopeEvent,
    "url.vision.completed.dlq": DlqEnvelopeEvent,
    "url.verdict.final.dlq": DlqEnvelopeEvent,
    "feedback.labels.dlq": DlqEnvelopeEvent,
}


@lru_cache(maxsize=16)
def load_json_schema(schema_filename: str) -> dict[str, Any]:
    """Load and parse a JSON Schema file from libs/schemas/jsonschema/."""
    schema_path = SCHEMA_DIR / schema_filename
    return json.loads(schema_path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


@lru_cache(maxsize=16)
def _get_validator(schema_filename: str) -> Draft202012Validator:
    schema = load_json_schema(schema_filename)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_event(topic: str, payload: dict[str, Any]) -> EventEnvelope:
    """Validate an event payload against both JSON Schema and its Pydantic v2 model."""
    if topic not in TOPIC_SCHEMA_MAP:
        raise ValueError(f"Unknown topic: {topic}")

    validator = _get_validator(TOPIC_SCHEMA_MAP[topic])
    validator.validate(payload)
    model_cls = TOPIC_MODEL_MAP[topic]
    return model_cls.model_validate(payload)
