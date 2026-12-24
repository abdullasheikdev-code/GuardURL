"""GuardURL Phase 7 FastAPI Security Copilot Service (RAG analyst assistant, port 8095)."""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from .auth import CopilotPrincipal, sanitize_url, verify_bearer_token
from .graph import run_investigation_graph
from .knowledge_base import THREAT_INTEL_DOCS
from .retriever import HybridCopilotRetriever

log = logging.getLogger("guardurl.copilot")

_CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "CORS_ORIGINS", "http://127.0.0.1:3000,http://localhost:3000"
    ).split(",")
    if origin.strip()
]

app = FastAPI(
    title="GuardURL Security Copilot",
    version="1.0.0",
    description="RAG security analyst assistant grounded in MITRE ATT&CK and tenant scan history.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_RETRIEVER = HybridCopilotRetriever()


class CopilotAskRequest(BaseModel):
    """Rejects client-forged tenant_id fields cleanly (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=2, max_length=2000)
    target_url: str | None = Field(default=None, max_length=4096)
    verdict: str | None = Field(default=None, max_length=64)
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    signals: list[str] = Field(default_factory=list, max_length=12)
    scan_id: str | None = Field(default=None, max_length=64)
    scan_evidence: dict[str, Any] | None = Field(default=None)


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "copilot-service",
        "advisory_only": True,
        "knowledge_docs": len(THREAT_INTEL_DOCS),
    }


@app.get("/v1/copilot/playbooks")
def list_playbooks(_: CopilotPrincipal = Depends(verify_bearer_token)) -> dict[str, Any]:
    return {
        "playbooks": [
            {
                "doc_id": d.doc_id,
                "technique_id": d.technique_id,
                "title": d.title,
                "summary": d.plain_summary,
                "recommended_steps": list(d.recommended_steps),
            }
            for d in THREAT_INTEL_DOCS
        ]
    }


@app.post("/v1/copilot/ask")
def ask_copilot(
    req: CopilotAskRequest,
    principal: CopilotPrincipal = Depends(verify_bearer_token),
) -> dict[str, Any]:
    if req.target_url:
        log.info("copilot_ask tenant=%s url=%s", principal.tenant_slug, sanitize_url(req.target_url))

    result = run_investigation_graph(
        retriever=_RETRIEVER,
        tenant_id=principal.tenant_id,
        question=req.question,
        target_url=req.target_url,
        verdict=req.verdict,
        risk_score=req.risk_score,
        signals=req.signals,
        scan_id=req.scan_id,
        scan_evidence=req.scan_evidence,
    )
    result["tenant_slug"] = principal.tenant_slug
    return result


@app.post("/v1/copilot/investigate")
def investigate_evidence(
    req: CopilotAskRequest,
    principal: CopilotPrincipal = Depends(verify_bearer_token),
) -> dict[str, Any]:
    """Generate a structured, evidence-grounded SOC investigation dossier (advisory only)."""
    return ask_copilot(req, principal)
