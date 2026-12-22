"""Sanitized Markdown incident report exporter (FR-016, AC-08)."""

from __future__ import annotations

from typing import Any

from ..models import Incident, SimulatedAction
from ..redaction import sanitize_payload


def render_markdown_report(incident: Incident, actions: list[SimulatedAction]) -> str:
    """Build a structured, evidence-linked Markdown report with explicit simulation labels."""
    risk = incident.risk or {}
    det = incident.detections or {}
    dec = incident.deception or {}
    inv = incident.investigation or {}
    intel = incident.intelligence or {}
    resp = incident.response or {}
    rep = incident.report or {}
    approval = resp.get("approval")

    mode_label = (incident.source_mode or "replay").upper()
    lines: list[str] = [
        f"# ARMAR Incident Report — {incident.title}",
        "",
        f"> **SOURCE MODE:** `{mode_label}` | **ENFORCEMENT:** `SIMULATED ONLY — NO HOST FIREWALL CHANGES`",
        "",
        "## 1. Incident Metadata",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Incident ID | `{incident.id}` |",
        f"| Case Version | `v{incident.case_version or 1}` |",
        f"| Status | `{incident.status}` |",
        f"| Approval Status | `{incident.approval_status}` |",
        f"| Source | `{incident.source}` (`{mode_label}`) |",
        f"| Opened At (UTC) | `{incident.created_at.isoformat() if incident.created_at else 'unknown'}` |",
        f"| Policy Version | `{risk.get('policy_version', 'v0.1')}` |",
        f"| Risk Score | **{incident.risk_score if incident.risk_score is not None else 'N/A'}/100** ({incident.risk_severity or 'Unscored'}) |",
        f"| Evidence Confidence | `{risk.get('confidence', 'N/A')}` ({risk.get('confidence_label', 'unknown')}) |",
        f"| Factor Coverage | `{int((risk.get('coverage', 0) or 0) * 100)}%` |",
        "",
        "## 2. Executive Summary (Observed Facts)",
        "",
        str(rep.get("executive_summary") or det.get("summary") or "No summary recorded."),
        "",
        "## 3. Observed Facts vs. Unknowns & Hypotheses",
        "",
        "### Observed Findings",
        f"- Events ingested: **{det.get('event_count', 0)}** (auth failures: **{det.get('auth_failure_count', 0)}**)",
        f"- Decoy interactions: **{dec.get('interaction_count', 0)}** (successful decoy logins: **{dec.get('successful_logins', 0)}**, decoy data accesses: **{dec.get('data_access_events', 0)}**)",
        f"- Local IOC matches: **{intel.get('malicious_indicator_count', 0)}**",
        "",
        "### Unknowns / Limitations",
    ]
    unknowns = list(risk.get("unknown_factors") or [])
    if unknowns:
        for item in unknowns:
            lines.append(f"- Unknown factor: `{item}` (not treated as confirmed safe or malicious).")
    else:
        lines.append("- No missing configured factor flagged.")
    for lim in rep.get("limitations") or [
        "All telemetry is treated as untrusted data.",
        "MITRE ATT&CK mappings are rule-based hypotheses, not confirmed attribution.",
        "Containment ledger is SIMULATED ONLY, but approved controls are enforced at the protected website application layer (HTTP 403 block / 429 rate limit / 401 session revoke). No host firewall mutation occurs.",
    ]:
        lines.append(f"- {lim}")

    lines.extend(["", "## 4. Chronological Evidence Timeline", ""])
    events_by_id = {
        str(e.get("timestamp")): e.get("event_id", "unknown") for e in (incident.raw_events or [])
    }
    timeline = inv.get("timeline") or []
    if timeline:
        lines.append("| # | Event ID | Timestamp (UTC) | Type | Asset | Source IP |")
        lines.append("|---|---|---|---|---|---|")
        for row in timeline:
            ev_id = events_by_id.get(str(row.get("timestamp")), f"step-{row.get('step')}")
            lines.append(
                f"| {row.get('step')} | `{ev_id}` | `{row.get('timestamp')}` | "
                f"`{row.get('event_type')}` | `{row.get('asset') or '-'}` | `{row.get('source_ip') or '-'}` |"
            )
    else:
        lines.append("_No timeline entries recorded._")

    lines.extend(["", "## 5. Risk Factor Breakdown", ""])
    breakdown = risk.get("breakdown") or []
    if breakdown:
        lines.append("| Factor | Raw | Normalized | Weight | Points | Rationale |")
        lines.append("|---|---|---|---|---|---|")
        for item in breakdown:
            lines.append(
                f"| `{item.get('factor')}` | {item.get('raw')} | {item.get('normalized')} | "
                f"{item.get('weight')} | **{item.get('points')}** | {item.get('reason')} |"
            )
    else:
        lines.append("_Score breakdown unavailable._")

    lines.extend(["", "## 6. Proposed, Approved, Rejected & Simulated Actions", ""])
    recommended = resp.get("recommended_actions") or []
    if recommended:
        lines.append("| Action | Target | Impact | Approval Required | Reason |")
        lines.append("|---|---|---|---|---|")
        for act in recommended:
            lines.append(
                f"| `{act.get('action')}` | `{act.get('target')}` | `{act.get('impact')}` | "
                f"`{'yes' if act.get('requires_approval') else 'no'}` | {act.get('reason')} |"
            )
    else:
        lines.append("_No recommended actions._")

    real_enforced = list(resp.get("real_enforced_actions") or []) + list(resp.get("auto_enforced_actions") or [])
    if real_enforced:
        lines.extend(["", "### Real Application-Level Enforcement on Protected Website", ""])
        lines.append("| Control ID | Type | Target | Status | Applied By | Enforcement Layer |")
        lines.append("|---|---|---|---|---|---|")
        for ctl in real_enforced:
            lines.append(
                f"| `{ctl.get('control_id')}` | `{ctl.get('action_type')}` | `{ctl.get('target')}` | "
                f"`{ctl.get('status')}` | `{ctl.get('applied_by')}` | `{ctl.get('enforcement_layer', 'website_application')}` |"
            )

    if approval:
        sanitized_approval = sanitize_payload(approval)
        lines.extend(
            [
                "",
                "### Human Approval Decision",
                f"- Decision: **{sanitized_approval.get('decision')}**",
                f"- Decided by: `{sanitized_approval.get('decided_by')}`",
                f"- Decided at (UTC): `{sanitized_approval.get('decided_at')}`",
                f"- Rationale/Note: {sanitized_approval.get('note') or '_none_'}",
            ]
        )

    lines.extend(["", "### Simulated Containment Ledger (SIMULATION ONLY)", ""])
    if actions:
        lines.append("| Action ID | Type | Target | Status | Applied At | Expires At | Rollback |")
        lines.append("|---|---|---|---|---|---|---|")
        for act in actions:
            lines.append(
                f"| `{act.action_id}` | `{act.action_type}` | `{act.target}` | `{act.status}` | "
                f"`{act.applied_at.isoformat() if act.applied_at else '-'}` | "
                f"`{act.expires_at.isoformat() if act.expires_at else '-'}` | "
                f"`{act.rolled_back_at.isoformat() if act.rolled_back_at else 'none'}` |"
            )
    else:
        lines.append("_No simulated containment actions have been applied._")

    if incident.notes:
        lines.extend(["", "## 7. Analyst Review Notes", ""])
        for note in incident.notes:
            lines.append(
                f"- **[{note.get('category', 'review')}]** `{note.get('timestamp')}` by `{note.get('actor_id')}`: {note.get('note')}"
            )

    ai = rep.get("ai_analysis") or inv.get("ai_analysis") or {}
    ai_status = rep.get("ai_status") or ai.get("status") or "unavailable"
    lines.extend(["", "## 8. AI Analysis (Google Gemini)", ""])
    lines.append(f"- Status: **{ai_status}**")
    lines.append(
        f"- Provider: `{ai.get('provider', 'google_gemini')}` | Model: `{ai.get('model', 'not configured')}` | "
        f"Schema validated: `{ai.get('schema_validated', False)}` | Duration: `{ai.get('duration_ms', 'n/a')} ms`"
    )
    if ai_status == "completed" and ai.get("output"):
        out = ai["output"]
        lines.append(f"- Attack classification: {out.get('attack_classification')}")
        lines.append(f"- Confidence: `{out.get('confidence')}`")
        techniques = out.get("mitre_techniques") or []
        lines.append(f"- MITRE ATT&CK hypotheses: {', '.join(techniques) if techniques else 'none listed'}")
        lines.append("")
        lines.append("### Timeline Explanation")
        lines.append(str(out.get("timeline_explanation") or "Not provided."))
        lines.append("")
        lines.append("### Risk Assessment Assistance")
        lines.append(str(out.get("risk_assessment") or "Not provided."))
        lines.append("")
        lines.append("### Defensive Recommendations (AI advisory only)")
        for rec in out.get("defensive_recommendations") or []:
            lines.append(f"- {rec}")
        lines.append("")
        lines.append("### Incident Report Narrative")
        lines.append(str(out.get("incident_report_summary") or "Not provided."))
    else:
        lines.append(
            f"- AI unavailable / not executed: {ai.get('reason') or 'No Gemini analysis was produced for this incident.'}"
        )
        lines.append("- No AI output is claimed or simulated. Deterministic agent results above remain the source of truth.")

    lines.extend(
        [
            "",
            "---",
            "_Generated by ARMAR Defense Agent. All payload secrets redacted per DATA-01 / NFR-008._",
        ]
    )
    return "\n".join(lines)
