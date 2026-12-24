"""Structured Investigation Graph for GuardURL Security Copilot.

Pipeline steps:
1. classify_intent -> understand whether user asks about a specific URL, incident response, or team alert
2. retrieve_context -> pull top MITRE ATT&CK patterns + RLS-scoped tenant scan history
3. evaluate_url_evidence -> run offline lexical feature summary if URL provided (advisory only)
4. synthesize_advisory -> assemble plain-English guidance + action checklist + citations
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .auth import sanitize_url
from .evidence_loader import extract_grounded_facts, fetch_scan_record_rls, sanitize_untrusted_text
from .report_builder import build_investigation_dossier
from .retriever import HybridCopilotRetriever

_INJECTION_PATTERNS = re.compile(
    r"(ignore (all |previous )?instructions|system\s*:|reveal (secret|token|jwt|key)|override verdict)",
    re.IGNORECASE,
)


def _sanitize_untrusted_text(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", raw).strip()
    return _INJECTION_PATTERNS.sub("[FILTERED_UNTRUSTED_TEXT]", cleaned)


@dataclass(slots=True)
class InvestigationState:
    tenant_id: str
    question: str
    target_url: str | None = None
    verdict: str | None = None
    risk_score: float | None = None
    signals: list[str] = field(default_factory=list)
    intent: str = "general_guidance"
    host: str | None = None
    intel_matches: list[dict[str, Any]] = field(default_factory=list)
    tenant_history: dict[str, Any] = field(default_factory=dict)
    checklist: list[str] = field(default_factory=list)
    headline: str = ""
    explanation: str = ""


def _classify_intent(question: str, target_url: str | None) -> str:
    q = question.lower()
    if any(w in q for w in ("draft", "email", "alert", "notify", "message", "team")):
        return "draft_team_advisory"
    if target_url or "http://" in q or "https://" in q:
        return "investigate_link"
    if any(w in q for w in ("clicked", "entered", "compromise", "reset", "incident")):
        return "incident_response"
    return "general_guidance"


def run_investigation_graph(
    *,
    retriever: HybridCopilotRetriever,
    tenant_id: str,
    question: str,
    target_url: str | None = None,
    verdict: str | None = None,
    risk_score: float | None = None,
    signals: list[str] | None = None,
    scan_id: str | None = None,
    scan_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    db_record = fetch_scan_record_rls(tenant_id=tenant_id, scan_id=scan_id) if scan_id else None
    merged_evidence = dict(scan_evidence or {})
    if db_record:
        target_url = target_url or db_record.get("raw_url")
        verdict = verdict or db_record.get("verdict")
        if risk_score is None:
            risk_score = db_record.get("risk_score")
        merged_evidence.setdefault("enrichment_data", db_record.get("enrichment_data"))
        merged_evidence.setdefault("shap_explanation", db_record.get("shap_explanation"))

    state = InvestigationState(
        tenant_id=tenant_id,
        question=_sanitize_untrusted_text(question)[:2000],
        target_url=_sanitize_untrusted_text(sanitize_url(target_url.strip())) if target_url else None,
        verdict=verdict.upper() if verdict else None,
        risk_score=risk_score,
        signals=[_sanitize_untrusted_text(s)[:120] for s in (signals or [])],
    )

    # Node 1: Classify Intent & extract clean host
    state.intent = _classify_intent(state.question, state.target_url)
    if state.target_url:
        parsed = urlsplit(
            state.target_url if "://" in state.target_url else f"http://{state.target_url}"
        )
        state.host = (parsed.hostname or "").lower() or None

    # Node 2: Retrieve threat intel + tenant-isolated scan history
    state.intel_matches = retriever.retrieve_intel(
        question=state.question,
        target_url=state.target_url,
        risk_signals=state.signals,
        top_k=3,
    )
    state.tenant_history = retriever.lookup_past_tenant_scans(
        tenant_id=state.tenant_id,
        host=state.host,
    )

    # Node 3 & 4: Synthesize plain-language, non-overriding advisory response
    score100 = int(round(state.risk_score * 100)) if state.risk_score is not None else None
    is_high_risk = (
        state.verdict in {"BLOCK", "PHISHING", "MALICIOUS"}
        or (state.risk_score is not None and state.risk_score >= 0.75)
    )
    is_caution = (
        state.verdict in {"WARN", "SUSPICIOUS", "UNCERTAIN_SLOW_PATH"}
        or (state.risk_score is not None and 0.30 <= state.risk_score < 0.75)
    )

    if state.intent == "draft_team_advisory":
        target_label = state.host or "an unverified external website"
        state.headline = f"Ready-to-Send Team Security Notice ({target_label})"
        state.explanation = (
            f"Team Notice: Do not open or enter credentials on {target_label}. "
            f"GuardURL flagged suspicious patterns consistent with {state.intel_matches[0]['title']}. "
            "Always navigate directly to official company bookmarks and report unexpected emails immediately."
        )
    elif state.intent == "incident_response":
        state.headline = "Immediate Containment Checklist"
        state.explanation = (
            "If someone already clicked a suspicious link or entered credentials, act quickly to contain "
            "session cookies and OAuth permissions before attackers escalate access."
        )
    elif state.host and is_high_risk:
        state.headline = (
            f"High-Risk Impersonation Pattern Detected on {state.host}"
            + (f" ({score100} / 100)" if score100 is not None else "")
        )
        state.explanation = (
            f"This destination matches {state.intel_matches[0]['title']}. "
            f"{state.intel_matches[0]['summary']} Keep this domain blocked in your organization rules."
        )
    elif state.host and is_caution:
        state.headline = f"Caution Advised for {state.host}"
        state.explanation = (
            f"GuardURL recommends verifying {state.host} carefully before entering credentials. "
            f"{state.intel_matches[0]['summary']}"
        )
    else:
        state.headline = state.intel_matches[0]["title"]
        state.explanation = state.intel_matches[0]["summary"]

    seen_steps: list[str] = []
    for doc in state.intel_matches[:2]:
        for step in doc["recommended_steps"]:
            if step not in seen_steps:
                seen_steps.append(step)
    if state.signals:
        sig_note = "Verified signals attached to this review: " + ", ".join(state.signals[:4]) + "."
        state.checklist = seen_steps[:4] + [sig_note]
    else:
        state.checklist = seen_steps[:5]

    grounded = extract_grounded_facts(
        target_url=state.target_url,
        enrichment_data=merged_evidence.get("enrichment_data"),
        shap_explanation=merged_evidence.get("shap_explanation"),
        vision_result=merged_evidence.get("vision_result"),
        behavioral_result=merged_evidence.get("behavioral_result"),
        graph_context=merged_evidence.get("graph_context"),
    )
    if grounded["claims"]:
        evidence_summary = " ".join(c["detail"] for c in grounded["claims"][:3])
        state.explanation = f"{state.explanation} Verified scan evidence: {evidence_summary}"

    citations = [
        {
            "technique_id": doc["technique_id"],
            "title": doc["title"],
            "relevance": doc["similarity"],
            "summary": doc["summary"],
        }
        for doc in state.intel_matches
    ]
    dossier = build_investigation_dossier(
        target_url=state.target_url,
        verdict=state.verdict,
        risk_score=state.risk_score,
        grounded_evidence=grounded,
        citations=citations,
        recommended_actions=state.checklist,
    )

    return {
        "advisory_only": True,
        "overrides_verdict": False,
        "intent": state.intent,
        "headline": state.headline,
        "plain_answer": sanitize_untrusted_text(state.explanation, max_len=2400),
        "recommended_checklist": state.checklist,
        "citations": citations,
        "tenant_history": state.tenant_history,
        "grounded_evidence": grounded,
        "investigation_dossier": dossier,
        "graph_trace": [
            "classify_intent",
            "load_rls_and_scan_evidence",
            "retrieve_mitre_knowledge",
            "query_tenant_scan_history",
            "synthesize_non_overriding_dossier",
        ],
    }
