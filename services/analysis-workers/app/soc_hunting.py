"""Enterprise SOC Threat Hunting (safe parameterized queries) & Incident Case Management."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

ALLOWED_HUNT_KEYS = frozenset(
    {
        "host_contains",
        "verdict",
        "min_risk_score",
        "max_risk_score",
        "ip",
        "asn_contains",
        "tls_issuer_contains",
        "brand",
        "feed_provider",
    }
)
ALLOWED_VERDICTS = frozenset({"BENIGN", "SUSPICIOUS", "PHISHING", "MALICIOUS", "UNKNOWN"})
CASE_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"TRIAGING", "CONTAINED", "CLOSED"},
    "TRIAGING": {"CONTAINED", "CLOSED", "OPEN"},
    "CONTAINED": {"CLOSED", "TRIAGING"},
    "CLOSED": {"OPEN"},
}
SEVERITY_SLA_HOURS = {"CRITICAL": 1, "HIGH": 4, "MEDIUM": 24, "LOW": 72}


def compile_hunt_sql(filters: dict[str, Any], *, tenant_id: str) -> tuple[str, list[Any]]:
    """Compile validated threat-hunting filters into strictly parameterized SQL for scan_reports."""
    if not tenant_id:
        raise ValueError("tenant_id required")
    unknown = set(filters.keys()) - ALLOWED_HUNT_KEYS
    if unknown:
        raise ValueError(f"Unsupported hunt filter keys: {sorted(unknown)}")

    clauses = ["tenant_id = %s"]
    params: list[Any] = [tenant_id]

    if "host_contains" in filters and filters["host_contains"] is not None:
        val = str(filters["host_contains"]).strip()
        if ";" in val or "--" in val or "/*" in val:
            raise ValueError("Disallowed SQL control sequence in hunt filter")
        clauses.append("normalized_host ILIKE %s")
        params.append(f"%{val}%")

    if "verdict" in filters and filters["verdict"] is not None:
        v = str(filters["verdict"]).strip().upper()
        if v not in ALLOWED_VERDICTS:
            raise ValueError(f"Invalid hunt verdict '{v}'")
        clauses.append("verdict = %s")
        params.append(v)

    if "min_risk_score" in filters and filters["min_risk_score"] is not None:
        clauses.append("risk_score >= %s")
        params.append(float(filters["min_risk_score"]))

    if "max_risk_score" in filters and filters["max_risk_score"] is not None:
        clauses.append("risk_score <= %s")
        params.append(float(filters["max_risk_score"]))

    if "ip" in filters and filters["ip"] is not None:
        clauses.append("enrichment_data->'dns'->'addresses' @> %s::jsonb")
        params.append(json.dumps([str(filters["ip"]).strip()]))

    if "asn_contains" in filters and filters["asn_contains"] is not None:
        val = str(filters["asn_contains"]).strip()
        if ";" in val or "--" in val:
            raise ValueError("Disallowed SQL control sequence in hunt filter")
        clauses.append("COALESCE(enrichment_data->'dns'->>'asn_org', '') ILIKE %s")
        params.append(f"%{val}%")

    if "tls_issuer_contains" in filters and filters["tls_issuer_contains"] is not None:
        val = str(filters["tls_issuer_contains"]).strip()
        if ";" in val or "--" in val:
            raise ValueError("Disallowed SQL control sequence in hunt filter")
        clauses.append("COALESCE(enrichment_data->'tls'->>'issuer', '') ILIKE %s")
        params.append(f"%{val}%")

    if "brand" in filters and filters["brand"] is not None:
        val = str(filters["brand"]).strip()
        clauses.append("COALESCE(enrichment_data->>'matched_brand', '') ILIKE %s")
        params.append(f"%{val}%")

    sql = (
        "SELECT id, raw_url, normalized_host, verdict, risk_score, enrichment_data, created_at "
        "FROM scan_reports WHERE " + " AND ".join(clauses) + " ORDER BY created_at DESC LIMIT 200"
    )
    return sql, params


def run_hunt_records(
    records: list[dict[str, Any]],
    *,
    tenant_id: str,
    filters: dict[str, Any],
) -> list[dict[str, Any]]:
    """Execute strict tenant-isolated hunt filtering in memory."""
    # Reuse strict validation rules before scanning
    compile_hunt_sql(filters, tenant_id=tenant_id)
    out: list[dict[str, Any]] = []
    for rec in records:
        if rec.get("tenant_id") != tenant_id:
            continue
        host = str(rec.get("normalized_host") or "").lower()
        verdict = str(rec.get("verdict") or "").upper()
        score = float(rec.get("risk_score") or 0.0)
        enr = rec.get("enrichment_data") or {}
        dns = enr.get("dns") or {}
        tls = enr.get("tls") or {}

        if filters.get("host_contains") and str(filters["host_contains"]).lower() not in host:
            continue
        if filters.get("verdict") and verdict != str(filters["verdict"]).upper():
            continue
        if filters.get("min_risk_score") is not None and score < float(filters["min_risk_score"]):
            continue
        if filters.get("max_risk_score") is not None and score > float(filters["max_risk_score"]):
            continue
        if filters.get("ip") and str(filters["ip"]).strip() not in (dns.get("addresses") or []):
            continue
        if filters.get("asn_contains") and str(filters["asn_contains"]).lower() not in str(dns.get("asn_org") or "").lower():
            continue
        if filters.get("tls_issuer_contains") and str(filters["tls_issuer_contains"]).lower() not in str(tls.get("issuer") or "").lower():
            continue
        if filters.get("brand") and str(filters["brand"]).lower() not in str(enr.get("matched_brand") or rec.get("matched_brand") or "").lower():
            continue
        if filters.get("feed_provider"):
            prov = str(filters["feed_provider"]).lower()
            checked = [str(p).lower() for p in ((enr.get("threat_intel") or {}).get("providers_checked") or [])]
            if prov not in checked:
                continue
        out.append(rec)
    return out


class SocCaseManager:
    """Tenant-isolated SOC case workflow manager with SLA tracking."""

    def __init__(self) -> None:
        self._cases: dict[str, dict[str, Any]] = {}

    def create_case(
        self,
        *,
        tenant_id: str,
        title: str,
        severity: str,
        target_indicator: str,
        summary: str = "",
        created_by: str = "analyst",
    ) -> dict[str, Any]:
        sev = severity.strip().upper()
        if sev not in SEVERITY_SLA_HOURS:
            raise ValueError(f"Unsupported case severity '{sev}'")
        now = datetime.now(timezone.utc)
        case_id = str(uuid.uuid4())
        case = {
            "case_id": case_id,
            "tenant_id": tenant_id,
            "title": title.strip()[:180],
            "status": "OPEN",
            "severity": sev,
            "target_indicator": target_indicator.strip()[:320],
            "summary": summary.strip()[:1000],
            "sla_due_at": (now + timedelta(hours=SEVERITY_SLA_HOURS[sev])).isoformat().replace("+00:00", "Z"),
            "created_by": created_by,
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "updated_at": now.isoformat().replace("+00:00", "Z"),
            "notes": [],
        }
        self._cases[case_id] = case
        return dict(case)

    def list_cases(self, *, tenant_id: str, status: str | None = None) -> list[dict[str, Any]]:
        return [
            dict(c)
            for c in self._cases.values()
            if c["tenant_id"] == tenant_id and (not status or c["status"] == status.upper())
        ]

    def transition_case(
        self,
        *,
        tenant_id: str,
        case_id: str,
        new_status: str,
        note: str | None = None,
        actor: str = "analyst",
    ) -> dict[str, Any]:
        case = self._cases.get(case_id)
        if not case:
            raise KeyError(f"Case {case_id} not found")
        if case["tenant_id"] != tenant_id:
            raise PermissionError("Cross-tenant case access denied")
        nxt = new_status.strip().upper()
        cur = case["status"]
        if nxt != cur and nxt not in CASE_TRANSITIONS.get(cur, set()):
            raise ValueError(f"Invalid workflow transition {cur} -> {nxt}")
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        case["status"] = nxt
        case["updated_at"] = now_iso
        if note and note.strip():
            case["notes"].append({"author": actor, "note": note.strip()[:500], "created_at": now_iso})
        return dict(case)


def sign_soar_webhook(secret: str, event_type: str, payload: dict[str, Any]) -> dict[str, str]:
    """Produce deterministic HMAC-SHA256 signature headers for outbound SOAR webhooks."""
    body = json.dumps({"event_type": event_type, "payload": payload}, sort_keys=True, separators=(",", ":"))
    sig = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"body": body, "X-GuardURL-Signature": f"sha256={sig}"}
