"""Postgres writer for ``url.verdict.final`` (runs inside analysis-workers, per ADR 008).

* Calls ``ensure_scan_reports_partitions()`` once on startup (ADR 008).
* Every write runs in a transaction as ``guardurl_app`` with ``app.tenant_id`` set, so
  Row-Level Security (ADR 005) is enforced even for the writer.
* Idempotent: Kafka is at-least-once, so a replayed event updates the same ``scan_id`` row.
"""

from __future__ import annotations

import json
from typing import Any

UPDATE_SQL = """
UPDATE scan_reports
   SET verdict = %(verdict)s, risk_score = %(risk_score)s, scan_stage = 'FINAL',
       lexical_features = %(lexical_features)s::jsonb,
       enrichment_data = %(enrichment_data)s::jsonb,
       shap_explanation = %(shap_explanation)s::jsonb,
       screenshot_s3_key = %(screenshot_s3_key)s
 WHERE id = %(scan_id)s AND tenant_id = %(tenant_id)s
"""

INSERT_SQL = """
INSERT INTO scan_reports (id, tenant_id, url_hash, raw_url, normalized_host, verdict, risk_score,
                          scan_stage, lexical_features, enrichment_data, shap_explanation,
                          screenshot_s3_key, created_at)
VALUES (%(scan_id)s, %(tenant_id)s, %(url_hash)s, %(raw_url)s, %(normalized_host)s, %(verdict)s,
        %(risk_score)s, 'FINAL', %(lexical_features)s::jsonb, %(enrichment_data)s::jsonb,
        %(shap_explanation)s::jsonb, %(screenshot_s3_key)s, %(occurred_at)s)
"""


def _params(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "scan_id": event["scan_id"],
        "tenant_id": event["tenant_id"],
        "url_hash": event["url_hash"],
        "raw_url": event["raw_url"],
        "normalized_host": event["normalized_host"],
        "verdict": event["verdict"],
        "risk_score": event["risk_score"],
        "lexical_features": json.dumps(event["lexical_features"]),
        "enrichment_data": json.dumps(event["enrichment_data"]),
        "shap_explanation": json.dumps(event["shap_explanation"]),
        "screenshot_s3_key": event["screenshot_s3_key"],
        "occurred_at": event["occurred_at"],
    }


class ScanReportWriter:
    def __init__(self, connection_factory: Any) -> None:
        """``connection_factory`` returns a DB-API connection (psycopg2 in production)."""
        self._connect = connection_factory

    def ensure_partitions(self, months_ahead: int = 3) -> None:
        conn = self._connect()
        try:
            with conn, conn.cursor() as cur:
                cur.execute("SELECT ensure_scan_reports_partitions(%s)", (months_ahead,))
        finally:
            conn.close()

    def write_final(self, event: dict[str, Any]) -> str:
        """Persist a validated final event. Returns ``"updated"`` or ``"inserted"``."""
        conn = self._connect()
        try:
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE guardurl_app")
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (event["tenant_id"],))
                params = _params(event)
                cur.execute(UPDATE_SQL, params)
                updated = cur.rowcount or 0
                if updated > 0:
                    return "updated"
                cur.execute(INSERT_SQL, params)
                return "inserted"
        finally:
            conn.close()
