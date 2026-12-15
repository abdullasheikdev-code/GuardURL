"""Vector retrieval over MITRE ATT&CK docs and tenant-scoped pgvector/session scan history."""

from __future__ import annotations

import os
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from .knowledge_base import THREAT_INTEL_DOCS, ThreatIntelDoc


class HybridCopilotRetriever:
    """Deterministic TF-IDF vector retriever with optional PostgreSQL pgvector tenant lookup."""

    def __init__(self) -> None:
        corpus = [
            f"{doc.technique_id} {doc.title} {doc.plain_summary} {' '.join(doc.keywords)}"
            for doc in THREAT_INTEL_DOCS
        ]
        self._vectorizer = TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words="english")
        self._doc_matrix = self._vectorizer.fit_transform(corpus)

    def retrieve_intel(
        self,
        *,
        question: str,
        target_url: str | None = None,
        risk_signals: list[str] | None = None,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        query_parts = [question]
        if target_url:
            query_parts.append(target_url.replace("/", " ").replace("-", " ").replace(".", " "))
        if risk_signals:
            query_parts.extend(risk_signals)
        query_text = " ".join(query_parts)

        q_vec = self._vectorizer.transform([query_text])
        sims = cosine_similarity(q_vec, self._doc_matrix).ravel()
        order = np.argsort(-sims)[:top_k]

        results: list[dict[str, Any]] = []
        for idx in order:
            doc: ThreatIntelDoc = THREAT_INTEL_DOCS[int(idx)]
            score = float(sims[int(idx)])
            if score <= 0.01 and len(results) >= 1:
                continue
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "technique_id": doc.technique_id,
                    "title": doc.title,
                    "summary": doc.plain_summary,
                    "recommended_steps": list(doc.recommended_steps),
                    "similarity": round(score, 4),
                }
            )
        if not results:
            doc = THREAT_INTEL_DOCS[0]
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "technique_id": doc.technique_id,
                    "title": doc.title,
                    "summary": doc.plain_summary,
                    "recommended_steps": list(doc.recommended_steps),
                    "similarity": 0.0,
                }
            )
        return results

    def lookup_past_tenant_scans(self, *, tenant_id: str, host: str | None) -> dict[str, Any]:
        """Attempt strict RLS-scoped PostgreSQL lookup; degrades cleanly when DB is offline."""
        if not host:
            return {"source": "none", "matches": []}
        pg_password = os.environ.get("POSTGRES_PASSWORD", "").strip()
        pg_db = os.environ.get("POSTGRES_DB", "").strip()
        pg_user = os.environ.get("POSTGRES_USER", "").strip()
        if not (pg_password and pg_db and pg_user):
            return {"source": "local_session_only", "matches": []}

        try:
            import psycopg2

            conn = psycopg2.connect(
                host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
                port=int(os.environ.get("POSTGRES_PORT", "5433")),
                dbname=pg_db,
                user=pg_user,
                password=pg_password,
                connect_timeout=1,
            )
            try:
                with conn, conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE guardurl_app")
                    cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                    cur.execute(
                        "SELECT id::text, normalized_host, verdict, risk_score, created_at "
                        "FROM scan_reports WHERE normalized_host = %s "
                        "ORDER BY created_at DESC LIMIT 3",
                        (host,),
                    )
                    rows = cur.fetchall()
                return {
                    "source": "postgresql_rls",
                    "matches": [
                        {
                            "scan_id": r[0],
                            "host": r[1],
                            "verdict": r[2],
                            "risk_score": float(r[3]),
                            "created_at": r[4].isoformat(),
                        }
                        for r in rows
                    ],
                }
            finally:
                conn.close()
        except Exception:
            return {"source": "local_session_only", "matches": []}
