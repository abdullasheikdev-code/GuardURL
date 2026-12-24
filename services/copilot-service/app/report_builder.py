"""Evidence-grounded SOC Investigation Dossier builder (advisory only, zero hallucinations)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def build_investigation_dossier(
    *,
    target_url: str | None,
    verdict: str | None,
    risk_score: float | None,
    grounded_evidence: dict[str, Any],
    citations: list[dict[str, Any]],
    recommended_actions: list[str],
) -> dict[str, Any]:
    """Assemble a reproducible Markdown + JSON SOC report strictly from verified scan claims."""
    claims = grounded_evidence.get("claims") or []
    unavailable = grounded_evidence.get("unavailable_sources") or []
    safe_url = grounded_evidence.get("target_url") or target_url or "N/A"
    verdict_label = (verdict or "UNSPECIFIED").upper()
    score_pct = f"{round(float(risk_score) * 100)} / 100" if risk_score is not None else "Not scored"

    lines = [
        "# GuardURL Evidence-Grounded Investigation Dossier",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}",
        f"- **Target URL:** `{safe_url}`",
        f"- **Engine Verdict:** `{verdict_label}`",
        f"- **Risk Score:** `{score_pct}`",
        "- **Advisory Notice:** Copilot explains verified evidence only and never overrides engine policy verdicts.",
        "",
        "## Verified Technical Evidence",
        "",
    ]
    if claims:
        for item in claims:
            lines.append(f"- **{item['category']}** (`{item['status']}`): {item['detail']}")
    else:
        lines.append("- No live enrichment, behavioral, vision, or graph telemetry was attached to this query.")

    if unavailable:
        lines.extend(
            [
                "",
                "## Unchecked / Unavailable Telemetry (Not Assumed Safe)",
                "",
                ", ".join(f"`{src}`" for src in unavailable),
            ]
        )

    lines.extend(["", "## Recommended Defensive Actions", ""])
    for step in recommended_actions:
        lines.append(f"1. {step}")

    if citations:
        lines.extend(["", "## ATT&CK & Playbook Citations", ""])
        for c in citations:
            lines.append(f"- **{c['technique_id']}** — {c['title']}")

    return {
        "target_url": safe_url,
        "verdict": verdict_label,
        "evidence_claims": claims,
        "unavailable_sources": unavailable,
        "recommended_actions": recommended_actions,
        "dossier_markdown": "\n".join(lines) + "\n",
    }
