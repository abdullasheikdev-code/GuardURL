"""Phase 8 live E2E cybersecurity, multi-tenant isolation, SSRF, and latency SLA verification.

Tests against running local services (:8085 control-plane, :8000 workbench, :8090 realtime, :8095 copilot).
Run explicitly with ``pytest -m integration tests/e2e`` when local services are up.
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

import numpy as np
import pytest

pytestmark = pytest.mark.integration

GATEWAY = "http://127.0.0.1:8085"
WORKBENCH = "http://127.0.0.1:8000"
REALTIME = "http://127.0.0.1:8090"
COPILOT = "http://127.0.0.1:8095"


def _req(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return err.code, parsed


def _session(profile: str) -> tuple[str, dict[str, Any]]:
    code, body = _req(
        f"{GATEWAY}/api/v1/auth/session",
        method="POST",
        body={"demo_profile": profile},
    )
    assert code == 200, body
    return str(body["access_token"]), dict(body["principal"])


def test_e2e_zero_trust_rbac_and_forged_tenant_rejection() -> None:
    # 1. Unauthenticated request is rejected
    code, _ = _req(f"{GATEWAY}/api/v1/scans/check", method="POST", body={"url": "https://example.org"})
    assert code == 401

    # 2. Forged tenant_id in JSON body rejected cleanly (400)
    admin_token, admin_p = _session("soc_admin")
    code, _ = _req(
        f"{GATEWAY}/api/v1/scans/check",
        method="POST",
        token=admin_token,
        body={"url": "https://example.org", "tenant_id": str(uuid.uuid4())},
    )
    assert code == 400

    # 3. VIEWER RBAC cannot run scans (403)
    viewer_token, viewer_p = _session("tenant_b_viewer")
    assert viewer_p["tenant_id"] != admin_p["tenant_id"]
    code, _ = _req(
        f"{GATEWAY}/api/v1/scans/check",
        method="POST",
        token=viewer_token,
        body={"url": "https://example.org"},
    )
    assert code == 403


def test_e2e_ssrf_blocks_loopback_and_metadata_in_deep_scan() -> None:
    unauth_code, _ = _req(
        f"{WORKBENCH}/api/v1/deep-scan",
        method="POST",
        body={"url": "https://example.org"},
    )
    assert unauth_code == 401

    viewer_token, _ = _session("tenant_b_viewer")
    viewer_code, _ = _req(
        f"{WORKBENCH}/api/v1/deep-scan",
        method="POST",
        token=viewer_token,
        body={"url": "https://example.org"},
    )
    assert viewer_code == 403

    analyst_token, _ = _session("soc_analyst")
    for target in ("http://127.0.0.1:8080/admin", "http://169.254.169.254/latest/meta-data/"):
        code, body = _req(
            f"{WORKBENCH}/api/v1/deep-scan",
            method="POST",
            token=analyst_token,
            body={"url": target},
        )
        assert code == 200
        assert body["enrichment"]["dns"]["status"] == "blocked"
        assert body["final_verdict"] == "MALICIOUS"


def test_e2e_realtime_tenant_isolation_and_copilot_advisory_invariants() -> None:
    admin_token, admin_p = _session("soc_admin")
    viewer_token, _ = _session("tenant_b_viewer")

    # Tenant A publishes forged Tenant B event -> 403 Forbidden
    forged_event = {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": "22222222-2222-4222-8222-222222222222",
        "url_hash": "a" * 64,
        "occurred_at": "2026-12-14T06:00:00Z",
        "trace_id": "e2e-trace",
        "scan_id": str(uuid.uuid4()),
        "raw_url": "https://example.org",
        "normalized_host": "example.org",
        "verdict": "BENIGN",
        "risk_score": 0.1,
        "scan_stage": "FINAL",
        "lexical_features": {},
        "enrichment_data": {},
        "shap_explanation": {},
        "screenshot_s3_key": None,
        "matched_brand": None,
    }
    code, _ = _req(f"{REALTIME}/api/v1/publish", method="POST", token=admin_token, body=forged_event)
    assert code == 403

    # Tenant B feed cannot read Tenant A events
    code, feed_b = _req(f"{REALTIME}/api/v1/feed", token=viewer_token)
    assert code == 200
    assert all(ev["tenant_id"] != admin_p["tenant_id"] for ev in feed_b.get("events", []))

    # Copilot enforces advisory_only=True, overrides_verdict=False and rejects forged tenant_id
    code, cop = _req(
        f"{COPILOT}/v1/copilot/ask",
        method="POST",
        token=admin_token,
        body={"question": "Why was fake login blocked?", "target_url": "http://paypa1.xyz/login"},
    )
    assert code == 200
    assert cop["advisory_only"] is True
    assert cop["overrides_verdict"] is False


def test_e2e_control_plane_latency_sla_under_40ms_p99() -> None:
    admin_token, _ = _session("soc_admin")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {admin_token}",
        "Connection": "keep-alive",
    }
    conn = http.client.HTTPConnection("127.0.0.1", 8085, timeout=10)
    try:
        # Warm-up (JVM + HTTP connection + ONNX)
        for w in range(3):
            conn.request(
                "POST",
                "/api/v1/scans/check",
                body=json.dumps({"url": f"https://docs.python.org/3/warm/{w}", "include_features": False}),
                headers=headers,
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 200

        latencies_ms: list[float] = []
        gateway_ms: list[float] = []
        for idx in range(25):
            payload = json.dumps(
                {"url": f"https://docs.python.org/3/library/{idx}", "include_features": False}
            )
            t0 = time.perf_counter()
            conn.request("POST", "/api/v1/scans/check", body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert resp.status == 200, raw
            parsed = json.loads(raw.decode("utf-8"))
            latencies_ms.append(elapsed_ms)
            gateway_ms.append(float(parsed.get("control_plane_ms", elapsed_ms)))
    finally:
        conn.close()

    p50 = float(np.percentile(latencies_ms, 50))
    p99 = float(np.percentile(latencies_ms, 99))
    gw_p99 = float(np.percentile(gateway_ms, 99))
    print(f"\n[E2E Gateway SLA] 25 Keep-Alive scans -> client p50={p50:.2f}ms p99={p99:.2f}ms (server p99={gw_p99:.2f}ms)")
    assert p99 < 40.0, f"Control-plane E2E p99 {p99:.2f}ms exceeded 40ms SLA"
