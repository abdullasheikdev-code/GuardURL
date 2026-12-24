"""Phase 9 tests: SOC Threat Hunting parameterized queries, SQLi protection, Case workflows & SOAR HMAC."""

from __future__ import annotations

import hashlib
import hmac

import pytest
from conftest import ROOT

from aw.soc_hunting import (  # type: ignore  # noqa: E402
    SocCaseManager,
    compile_hunt_sql,
    run_hunt_records,
    sign_soar_webhook,
)


def test_hunt_sql_compiler_blocks_injection_and_unknown_fields() -> None:
    sql, params = compile_hunt_sql(
        {"host_contains": "paypal", "verdict": "PHISHING", "min_risk_score": 70},
        tenant_id="tenant-1",
    )
    assert "tenant_id = %s" in sql
    assert params[0] == "tenant-1"

    with pytest.raises(ValueError, match="Unsupported hunt filter"):
        compile_hunt_sql({"raw_sql_expr": "1=1"}, tenant_id="tenant-1")

    with pytest.raises(ValueError, match="Disallowed SQL control sequence"):
        compile_hunt_sql({"host_contains": "foo'; DROP TABLE scan_reports;--"}, tenant_id="tenant-1")


def test_hunt_execution_enforces_strict_tenant_isolation() -> None:
    records = [
        {
            "tenant_id": "t-a",
            "normalized_host": "paypa1-a.xyz",
            "verdict": "PHISHING",
            "risk_score": 92,
            "enrichment_data": {"dns": {"addresses": ["198.51.100.42"], "asn_org": "BadHost"}, "tls": {"issuer": "R10"}},
        },
        {
            "tenant_id": "t-b",
            "normalized_host": "paypa1-b.xyz",
            "verdict": "PHISHING",
            "risk_score": 95,
            "enrichment_data": {"dns": {"addresses": ["198.51.100.42"], "asn_org": "BadHost"}, "tls": {"issuer": "R10"}},
        },
    ]
    res_a = run_hunt_records(records, tenant_id="t-a", filters={"ip": "198.51.100.42"})
    assert [r["normalized_host"] for r in res_a] == ["paypa1-a.xyz"]


def test_soc_case_lifecycle_tenant_isolation_and_soar_webhook_hmac() -> None:
    mgr = SocCaseManager()
    case = mgr.create_case(
        tenant_id="t-a",
        title="Investigate credential phishing cluster",
        severity="CRITICAL",
        target_indicator="paypa1-a.xyz",
    )
    assert case["status"] == "OPEN"

    # Cross-tenant modification MUST fail with PermissionError
    with pytest.raises(PermissionError):
        mgr.transition_case(tenant_id="t-b", case_id=case["case_id"], new_status="CLOSED")

    # Invalid skip OPEN -> CLOSED works only cleanly; check allowed vs disallowed (fake status raises ValueError)
    with pytest.raises(ValueError):
        mgr.transition_case(tenant_id="t-a", case_id=case["case_id"], new_status="INVALID_STATE")

    updated = mgr.transition_case(
        tenant_id="t-a",
        case_id=case["case_id"],
        new_status="CONTAINED",
        note="Blocked domain across gateway policy",
    )
    assert updated["status"] == "CONTAINED"
    assert len(updated["notes"]) == 1

    signed = sign_soar_webhook("webhook-test-secret", "case.contained", {"case_id": case["case_id"]})
    expected = hmac.new(b"webhook-test-secret", signed["body"].encode("utf-8"), hashlib.sha256).hexdigest()
    assert hmac.compare_digest(signed["X-GuardURL-Signature"], f"sha256={expected}")


def test_migration_004_soc_cases_hunting_enforces_rls() -> None:
    sql = (ROOT / "infra" / "docker" / "migrations" / "004_soc_cases_hunting.sql").read_text(encoding="utf-8")
    for tbl in ("soc_cases", "soc_case_notes", "saved_hunts"):
        assert f"CREATE TABLE IF NOT EXISTS {tbl}" in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "TO guardurl_app" in sql
