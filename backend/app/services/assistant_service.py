"""Evidence-grounded AI Assistant reasoning service (no invented facts)."""

from __future__ import annotations

from typing import Any

from ..config import get_settings
from ..models import Incident


def answer_question(message: str, incident: Incident | None, total_incidents: int, armed_traps: int) -> dict[str, Any]:
    """Answer an analyst question strictly from stored incident evidence and state."""
    q = message.strip().lower()
    settings = get_settings()

    if incident is None:
        return {
            "provider": "deterministic-grounded",
            "mode_label": "No LLM configured — grounded summary" if not settings.openai_api_key else "Grounded local reasoning",
            "incident_id": None,
            "reply": (
                f"Currently tracking **{total_incidents}** incident(s) with **{armed_traps}** armed decoy trap(s). "
                "Select an incident or click **Simulate Threat** to inspect evidence-linked timeline, score factors, "
                "MITRE ATT&CK hypotheses, and recommended simulated containment actions."
            ),
            "evidence_refs": [],
            "facts": [f"Stored incidents: {total_incidents}", f"Armed decoy traps: {armed_traps}"],
            "unknowns": ["No specific incident selected for case-level reasoning."],
        }

    risk = incident.risk or {}
    det = incident.detections or {}
    dec = incident.deception or {}
    inv = incident.investigation or {}
    intel = incident.intelligence or {}
    resp = incident.response or {}
    events = incident.raw_events or []
    evidence_ids = [str(e.get("event_id") or f"evt-{idx+1}") for idx, e in enumerate(events[:8])]
    breakdown = risk.get("breakdown") or []
    actions = resp.get("recommended_actions") or []
    unknowns = list(risk.get("unknown_factors") or [])
    if not settings.openai_api_key:
        unknowns.append("External LLM provider not configured; reasoning generated deterministically from stored case data.")

    if any(k in q for k in ("score", "risk", "why", "high", "critical", "factor")):
        top_factors = sorted(breakdown, key=lambda x: x.get("points", 0), reverse=True)[:4]
        factor_lines = [f"- `{f['factor']}`: **+{f['points']}** / {f['weight']} pts ({f['reason']})" for f in top_factors]
        reply = (
            f"Risk score for **{incident.title}** is **{incident.risk_score}/100 ({incident.risk_severity})** "
            f"under policy `{risk.get('policy_version', 'v0.1')}` "
            f"(confidence: **{risk.get('confidence_label', 'unknown')}** `{risk.get('confidence', 'N/A')}`, "
            f"coverage: **{int((risk.get('coverage', 0) or 0) * 100)}%**).\n\n"
            "Top contributing evidence factors:\n" + "\n".join(factor_lines)
        )
    elif any(k in q for k in ("evidence", "event", "timeline", "log", "proof", "ref")):
        tl = inv.get("timeline") or []
        sample = [f"- `#{t['step']}` `{t['timestamp']}` — `{t['event_type']}` on `{t.get('asset')}` from `{t.get('source_ip')}`" for t in tl[:6]]
        reply = (
            f"Case `v{incident.case_version}` has **{len(events)}** sanitized evidence event(s) "
            f"({dec.get('interaction_count', 0)} decoy interaction(s)):\n"
            + ("\n".join(sample) if sample else "- No timeline events stored.")
        )
    elif any(k in q for k in ("recommend", "action", "block", "approve", "defense", "contain", "ttl")):
        if actions:
            act_lines = [
                f"- `{a['action']}` on `{a['target']}` (impact: `{a['impact']}`, approval required: `{a['requires_approval']}`)"
                for a in actions
            ]
            reply = (
                f"Defense Agent status: **`{incident.approval_status}`** (low-impact rate limits auto-enforced at the protected website; high-impact actions enforced after human approval; no host firewall mutation).\n\n"
                "Recommended allowlisted actions:\n" + "\n".join(act_lines)
            )
        else:
            reply = "No containment action is currently recommended for this incident. Continue monitoring."
    elif any(k in q for k in ("mitre", "att&ck", "technique", "ttp", "attack")):
        techs = inv.get("techniques") or []
        if techs:
            t_lines = [f"- **{t['technique_id']} {t['name']}** ({t['evidence_count']} matching event(s))" for t in techs]
            reply = "Rule-based MITRE ATT&CK hypotheses (not confirmed attribution):\n" + "\n".join(t_lines)
        else:
            reply = "No MITRE ATT&CK rule matches triggered for this incident."
    elif any(k in q for k in ("unknown", "limit", "missing", "gap", "uncertain")):
        u_lines = [f"- {u}" for u in unknowns] or ["- No explicit unknowns flagged."]
        reply = "Explicit unknowns & limitations for this case:\n" + "\n".join(u_lines)
    else:
        reply = (
            f"Analyzing **{incident.title}** (`{(incident.source_mode or 'replay').upper()}` mode, case `v{incident.case_version}`):\n\n"
            f"- **Severity:** {incident.risk_score}/100 ({incident.risk_severity})\n"
            f"- **Detections:** {det.get('event_count', 0)} events, {det.get('auth_failure_count', 0)} auth failures\n"
            f"- **Deception:** {dec.get('interaction_count', 0)} trap interactions ({dec.get('successful_logins', 0)} synthetic logins)\n"
            f"- **Approval Gate:** `{incident.approval_status}` — all actions are simulated with TTL expiry.\n\n"
            "Ask me about *risk score factors*, *evidence timeline*, *MITRE ATT&CK hypotheses*, *recommended actions*, or *unknowns*."
        )

    return {
        "provider": "deterministic-grounded",
        "mode_label": "Grounded Evidence Engine (No LLM API key required)",
        "incident_id": incident.id,
        "reply": reply,
        "evidence_refs": evidence_ids,
        "facts": [
            f"risk_score={incident.risk_score}",
            f"event_count={det.get('event_count', 0)}",
            f"decoy_interactions={dec.get('interaction_count', 0)}",
            f"source_mode={incident.source_mode}",
        ],
        "unknowns": unknowns,
    }
