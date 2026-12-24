"""End-to-end tests for Threat Graph, File Intelligence, Omnichannel, and SOC Hunting APIs."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import time
import uuid

import pytest
from fastapi import HTTPException, UploadFile
from pydantic import ValidationError

from scripts.workbench_api import (
    _WORKBENCH_JWT_SECRET,
    _require_operator_jwt,
    analyze_sms_endpoint,
    analyze_uploaded_file,
    app,
    create_soc_case,
    execute_threat_hunt,
    observe_graph_indicator,
    query_threat_graph,
    transition_soc_case,
    CaseCreateRequest,
    CaseTransitionRequest,
    GraphObserveRequest,
    GraphQueryRequest,
    HuntRequest,
    SmsAnalyzeRequest,
)


def _jwt(tenant_id: str, role: str = "ANALYST") -> str:
    def _b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    h = _b64({"alg": "HS256", "typ": "JWT"})
    p = _b64(
        {
            "sub": "soc-1",
            "tenant_id": tenant_id,
            "tenant_slug": "acme",
            "role": role,
            "exp": int(time.time()) + 3600,
        }
    )
    sig = hmac.new(
        _WORKBENCH_JWT_SECRET.encode("utf-8"), f"{h}.{p}".encode("ascii"), hashlib.sha256
    ).digest()
    return f"{h}.{p}.{base64.urlsafe_b64encode(sig).decode('ascii').rstrip('=')}"


def test_platform_routes_registered_and_auth_and_forged_tenant_rejected() -> None:
    paths = {getattr(r, "path", "") for r in app.routes}
    for expected in (
        "/api/v1/intel/graph/observe",
        "/api/v1/intel/graph/query",
        "/api/v1/intel/graph/campaigns",
        "/api/v1/files/analyze",
        "/api/v1/channels/email",
        "/api/v1/channels/sms",
        "/api/v1/channels/qr",
        "/api/v1/soc/hunt",
        "/api/v1/soc/cases",
        "/api/v1/soc/cases/{case_id}",
    ):
        assert expected in paths

    with pytest.raises(HTTPException) as exc:
        _require_operator_jwt(None)
    assert exc.value.status_code == 401

    with pytest.raises(HTTPException) as exc_viewer:
        _require_operator_jwt(f"Bearer {_jwt(str(uuid.uuid4()), role='VIEWER')}")
    assert exc_viewer.value.status_code == 403

    with pytest.raises(ValidationError):
        HuntRequest.model_validate({"host_contains": "paypal", "tenant_id": str(uuid.uuid4())})


def test_platform_graph_hunt_and_case_flow_isolated_per_tenant() -> None:
    claims_a = _require_operator_jwt(f"Bearer {_jwt(str(uuid.uuid4()))}")
    claims_b = _require_operator_jwt(f"Bearer {_jwt(str(uuid.uuid4()))}")

    observe_graph_indicator(
        GraphObserveRequest(
            domain="paypa1-a.xyz",
            verdict="PHISHING",
            risk_score=92,
            ip="198.51.100.77",
            asn_org="BadHost",
            tls_fingerprint="cert-cluster-a",
        ),
        claims_a,
    )
    observe_graph_indicator(
        GraphObserveRequest(
            domain="paypa1-b.xyz",
            verdict="PHISHING",
            risk_score=91,
            ip="198.51.100.77",
            asn_org="BadHost",
            tls_fingerprint="cert-cluster-a",
        ),
        claims_a,
    )

    q_a = query_threat_graph(GraphQueryRequest(domain="paypa1-a.xyz", max_hops=2), claims_a)
    assert [r["domain"] for r in q_a["related_domains"]] == ["paypa1-b.xyz"]

    q_b = query_threat_graph(GraphQueryRequest(domain="paypa1-a.xyz", max_hops=2), claims_b)
    assert q_b["found"] is False

    hunt_a = execute_threat_hunt(HuntRequest(host_contains="paypa1"), claims_a)
    assert hunt_a["match_count"] >= 2

    hunt_b = execute_threat_hunt(HuntRequest(host_contains="paypa1"), claims_b)
    assert hunt_b["match_count"] == 0

    created = create_soc_case(
        CaseCreateRequest(
            title="Take down cluster",
            severity="CRITICAL",
            target_indicator="paypa1-a.xyz",
        ),
        claims_a,
    )["case"]

    with pytest.raises(HTTPException) as cross_err:
        transition_soc_case(created["case_id"], CaseTransitionRequest(status="CLOSED"), claims_b)
    assert cross_err.value.status_code == 403

    updated = transition_soc_case(
        created["case_id"],
        CaseTransitionRequest(status="CONTAINED", note="Blocked at gateway"),
        claims_a,
    )["case"]
    assert updated["status"] == "CONTAINED"


def test_platform_file_and_sms_endpoints() -> None:
    claims = _require_operator_jwt(f"Bearer {_jwt(str(uuid.uuid4()))}")
    sms_res = analyze_sms_endpoint(
        SmsAnalyzeRequest(message="Account suspended. Verify via https://bit.ly/3phish"),
        claims,
    )
    assert sms_res["verdict"] in {"SUSPICIOUS", "PHISHING"}

    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    up = UploadFile(file=io.BytesIO(eicar), filename="eicar.com")
    f_res = asyncio.run(analyze_uploaded_file(file=up, _claims=claims))
    assert f_res["risk_score"] >= 50
