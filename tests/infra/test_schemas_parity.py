"""Parity tests ensuring Draft 2020-12 JSON Schemas, Pydantic v2, and TS types agree."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest
from guardurl_schemas import (
    TOPIC_MODEL_MAP,
    TOPIC_SCHEMA_MAP,
    load_json_schema,
    validate_event,
)
from jsonschema import Draft202012Validator, FormatChecker, ValidationError as JsonSchemaError
from pydantic import ValidationError as PydanticError

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "libs" / "schemas" / "scripts"
TS_PATH = Path(__file__).resolve().parents[2] / "libs" / "schemas" / "typescript" / "index.ts"

TENANT_ID = "11111111-1111-4111-8111-111111111111"
EVENT_ID = "22222222-2222-4222-8222-222222222222"
SCAN_ID = "33333333-3333-4333-8333-333333333333"
FEEDBACK_ID = "44444444-4444-4444-8444-444444444444"
ANALYST_ID = "55555555-5555-4555-8555-555555555555"
URL_HASH = "a" * 64
OCCURRED_AT = "2026-12-09T10:00:00Z"


def _base_envelope() -> dict[str, object]:
    return {
        "schema_version": "1.0.0",
        "event_id": EVENT_ID,
        "tenant_id": TENANT_ID,
        "url_hash": URL_HASH,
        "occurred_at": OCCURRED_AT,
        "trace_id": "trace-abc-123",
    }


VALID_SAMPLES: dict[str, dict[str, object]] = {
    "url.scan.requested": {
        **_base_envelope(),
        "scan_id": SCAN_ID,
        "raw_url": "https://login.example-verify.test/auth",
        "normalized_host": "login.example-verify.test",
        "verdict": "SUSPICIOUS",
        "risk_score": 0.52,
        "scan_stage": "FAST_PATH",
        "lexical_features": {"url_length": 39, "dot_count": 2, "has_ip": False},
    },
    "url.enrichment.completed": {
        **_base_envelope(),
        "scan_id": SCAN_ID,
        "raw_url": "https://login.example-verify.test/auth",
        "normalized_host": "login.example-verify.test",
        "scan_stage": "ENRICHMENT",
        "enrichment_data": {"whois_age_days": 2, "tls_valid": True, "asn": "AS12345"},
        "shap_explanation": {"top_features": [{"name": "whois_age_days", "value": 0.41}]},
    },
    "url.sandbox.completed": {
        **_base_envelope(),
        "scan_id": SCAN_ID,
        "raw_url": "https://login.example-verify.test/auth",
        "normalized_host": "login.example-verify.test",
        "scan_stage": "SANDBOX",
        "screenshot_s3_key": f"screenshots/{TENANT_ID}/{SCAN_ID}.png",
        "dom_s3_key": f"screenshots/{TENANT_ID}/{SCAN_ID}.html",
        "http_status": 200,
    },
    "url.vision.completed": {
        **_base_envelope(),
        "scan_id": SCAN_ID,
        "raw_url": "https://login.example-verify.test/auth",
        "normalized_host": "login.example-verify.test",
        "matched_brand": "ExampleBank",
        "official_domain": "examplebank.test",
        "similarity": 0.91,
        "is_official_domain": False,
    },
    "url.verdict.final": {
        **_base_envelope(),
        "scan_id": SCAN_ID,
        "raw_url": "https://login.example-verify.test/auth",
        "normalized_host": "login.example-verify.test",
        "verdict": "PHISHING",
        "risk_score": 0.94,
        "scan_stage": "FINAL",
        "lexical_features": {"url_length": 39},
        "enrichment_data": {"whois_age_days": 2},
        "shap_explanation": {"top_features": []},
        "screenshot_s3_key": f"screenshots/{TENANT_ID}/{SCAN_ID}.png",
        "matched_brand": "ExampleBank",
    },
    "feedback.labels": {
        **_base_envelope(),
        "feedback_id": FEEDBACK_ID,
        "scan_id": SCAN_ID,
        "analyst_id": ANALYST_ID,
        "true_label": "PHISHING",
        "notes": "Confirmed credential harvester mimicking ExampleBank login.",
        "exported_for_training": False,
    },
    "url.scan.requested.dlq": {
        **_base_envelope(),
        "source_topic": "url.scan.requested",
        "original_payload": {"scan_id": SCAN_ID, "raw_url": "https://broken.test"},
        "error": "TimeoutError: WHOIS lookup exceeded 5000ms",
        "attempt_count": 3,
        "failed_at": "2026-12-09T10:00:05.123Z",
    },
}


def _build_invalid_cases() -> list[tuple[str, dict[str, object], str]]:
    cases: list[tuple[str, dict[str, object], str]] = []

    for topic, valid in VALID_SAMPLES.items():
        missing_trace = copy.deepcopy(valid)
        del missing_trace["trace_id"]
        cases.append((topic, missing_trace, "missing required trace_id"))

        bad_version = copy.deepcopy(valid)
        bad_version["schema_version"] = "2.0.0"
        cases.append((topic, bad_version, "unsupported major schema_version"))

        bad_uuid = copy.deepcopy(valid)
        bad_uuid["tenant_id"] = "not-a-uuid"
        cases.append((topic, bad_uuid, "invalid tenant_id UUID"))

        bad_hash = copy.deepcopy(valid)
        bad_hash["url_hash"] = "ABCD" * 16
        cases.append((topic, bad_hash, "uppercase non-lowercase url_hash"))

        bad_ts = copy.deepcopy(valid)
        bad_ts["occurred_at"] = "2026-12-09T10:00:00+05:30"
        cases.append((topic, bad_ts, "non-UTC timestamp"))

        extra_field = copy.deepcopy(valid)
        extra_field["unexpected"] = "forbid-me"
        cases.append((topic, extra_field, "unexpected additional property"))

    bad_score = copy.deepcopy(VALID_SAMPLES["url.scan.requested"])
    bad_score["risk_score"] = 1.25
    cases.append(("url.scan.requested", bad_score, "risk_score > 1.0"))

    bool_score = copy.deepcopy(VALID_SAMPLES["url.scan.requested"])
    bool_score["risk_score"] = True
    cases.append(("url.scan.requested", bool_score, "boolean risk_score"))

    bad_verdict = copy.deepcopy(VALID_SAMPLES["url.verdict.final"])
    bad_verdict["verdict"] = "SAFE"
    cases.append(("url.verdict.final", bad_verdict, "invalid verdict enum"))

    bad_stage = copy.deepcopy(VALID_SAMPLES["url.enrichment.completed"])
    bad_stage["scan_stage"] = "FINAL"
    cases.append(("url.enrichment.completed", bad_stage, "wrong scan_stage"))

    bad_status = copy.deepcopy(VALID_SAMPLES["url.sandbox.completed"])
    bad_status["http_status"] = 99
    cases.append(("url.sandbox.completed", bad_status, "http_status below 100"))

    bad_similarity = copy.deepcopy(VALID_SAMPLES["url.vision.completed"])
    bad_similarity["similarity"] = 1.5
    cases.append(("url.vision.completed", bad_similarity, "similarity above 1"))

    bad_flag = copy.deepcopy(VALID_SAMPLES["url.vision.completed"])
    bad_flag["is_official_domain"] = "yes"
    cases.append(("url.vision.completed", bad_flag, "non-boolean is_official_domain"))

    bad_label = copy.deepcopy(VALID_SAMPLES["feedback.labels"])
    bad_label["true_label"] = "UNKNOWN"
    cases.append(("feedback.labels", bad_label, "invalid true_label"))

    str_bool = copy.deepcopy(VALID_SAMPLES["feedback.labels"])
    str_bool["exported_for_training"] = "false"
    cases.append(("feedback.labels", str_bool, "string instead of boolean"))

    bad_attempts = copy.deepcopy(VALID_SAMPLES["url.scan.requested.dlq"])
    bad_attempts["attempt_count"] = 0
    cases.append(("url.scan.requested.dlq", bad_attempts, "attempt_count < 1"))

    bad_source_topic = copy.deepcopy(VALID_SAMPLES["url.scan.requested.dlq"])
    bad_source_topic["source_topic"] = "unknown.topic"
    cases.append(("url.scan.requested.dlq", bad_source_topic, "unknown source_topic"))

    return cases


INVALID_CASES = _build_invalid_cases()


def test_all_json_schemas_are_valid_draft_2020_12() -> None:
    for schema_filename in set(TOPIC_SCHEMA_MAP.values()):
        schema = load_json_schema(schema_filename)
        Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("topic", list(TOPIC_SCHEMA_MAP.keys()))
def test_valid_samples_pass_json_schema_and_pydantic(topic: str) -> None:
    sample_topic = "url.scan.requested.dlq" if topic.endswith(".dlq") else topic
    payload = copy.deepcopy(VALID_SAMPLES[sample_topic])

    schema = load_json_schema(TOPIC_SCHEMA_MAP[topic])
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validator.validate(payload)

    model_cls = TOPIC_MODEL_MAP[topic]
    model = model_cls.model_validate(payload)
    assert model.schema_version == "1.0.0"

    validated = validate_event(topic, payload)
    assert validated == model


@pytest.mark.parametrize(
    ("topic", "payload", "reason"),
    INVALID_CASES,
    ids=[f"{t}:{r}" for t, _, r in INVALID_CASES],
)
def test_invalid_samples_fail_json_schema_and_pydantic(
    topic: str,
    payload: dict[str, object],
    reason: str,
) -> None:
    schema = load_json_schema(TOPIC_SCHEMA_MAP[topic])
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    with pytest.raises(JsonSchemaError, match=".*"):
        validator.validate(payload)

    model_cls = TOPIC_MODEL_MAP[topic]
    with pytest.raises(PydanticError):
        model_cls.model_validate(payload)


def test_generated_typescript_types_are_up_to_date() -> None:
    sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from generate_ts import render_typescript  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    expected = render_typescript()
    actual = TS_PATH.read_text(encoding="utf-8")
    assert actual == expected, "Run `python3 libs/schemas/scripts/generate_ts.py` to sync TS types."
