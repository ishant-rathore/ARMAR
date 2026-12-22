"""Defense Agent: defensive response and incident reporting.

MVP role: combine the Response Agent and Reporting Agent duties.

Safety: this prototype only RECOMMENDS actions. It executes nothing.
Every recommended action comes from a fixed allowlist. High-impact actions,
and any action for a score at or above the approval threshold, need a human
decision before execution.
"""

from __future__ import annotations

import uuid
from typing import Any

from ..config import get_settings
from .common import trace_entry, utc_now_iso

AGENT = "Defense Agent"

ALLOWED_ACTIONS: dict[str, dict[str, str]] = {
    "monitor": {"impact": "none", "description": "Continue observation. No system change."},
    "alert": {"impact": "none", "description": "Send a security alert to the SOC queue."},
    "rate_limit_source_ip": {"impact": "medium", "description": "Apply a temporary rate limit at the protected website (HTTP 429). Low impact, auto-enforced."},
    "block_source_ip": {"impact": "high", "description": "Block the source IP at the protected website application layer (HTTP 403). Reversible."},
    "terminate_session": {"impact": "high", "description": "Terminate the suspicious session at the protected website (HTTP 401). Reversible."},
}

HIGH_IMPACT_ACTIONS = {"block_source_ip", "terminate_session"}


def _action(name: str, target: str, reason: str, requires_approval: bool) -> dict[str, Any]:
    spec = ALLOWED_ACTIONS[name]
    return {
        "action": name,
        "target": target,
        "impact": spec["impact"],
        "description": spec["description"],
        "reason": reason,
        "requires_approval": requires_approval,
        "allowed": True,
    }


def recommend_actions(
    risk: dict[str, Any],
    intelligence: dict[str, Any],
    investigation: dict[str, Any],
    approval_threshold: int,
) -> list[dict[str, Any]]:
    score = int(risk.get("score", 0))
    severity = str(risk.get("severity", "Low"))
    malicious_ips = [
        item["value"] for item in intelligence.get("indicators", []) if item.get("verdict") == "malicious"
    ]
    target_ips = malicious_ips or (
        list(investigation.get("source_ips", [])) if score >= 30 else []
    )
    actions: list[dict[str, Any]] = []

    if score < 30:
        actions.append(_action("monitor", "incident", "Low risk. Keep observing.", requires_approval=False))
        return actions

    actions.append(_action("alert", "soc_queue", f"Risk score {score} ({severity}). Notify the SOC.", requires_approval=False))

    if score >= 30 and target_ips:
        for ip in target_ips:
            actions.append(
                _action(
                    "rate_limit_source_ip",
                    ip,
                    f"Low-impact auto-protection for score {score} ({severity}) on source IP {ip}. Enforced at the protected website.",
                    requires_approval=False,
                )
            )

    if score >= 45 and target_ips:
        for ip in target_ips:
            actions.append(
                _action(
                    "block_source_ip",
                    ip,
                    f"High-impact containment for score {score} ({severity}) on source IP {ip}. Time-limited block at the protected website needs human approval.",
                    requires_approval=True,
                )
            )

    if score >= 60 and target_ips:
        for ip in target_ips:
            actions.append(
                _action(
                    "terminate_session",
                    f"session from {ip}",
                    f"Stop suspicious activity for score {score} ({severity}). User can re-authenticate later.",
                    requires_approval=True,
                )
            )

    return actions


def build_report(
    title: str,
    detections: dict[str, Any],
    deception: dict[str, Any],
    investigation: dict[str, Any],
    intelligence: dict[str, Any],
    risk: dict[str, Any],
    actions: list[dict[str, Any]],
    errors: list[str],
) -> dict[str, Any]:
    score = risk.get("score")
    severity = risk.get("severity")
    techniques = investigation.get("techniques", [])

    key_findings = [
        f"{detections.get('event_count', 0)} event(s), {detections.get('auth_failure_count', 0)} authentication failure(s), {len(detections.get('suspicious_patterns', []))} suspicious pattern group(s).",
        f"{deception.get('interaction_count', 0)} interaction(s) with decoy resources; {deception.get('successful_logins', 0)} successful decoy login(s); {deception.get('data_access_events', 0)} decoy data access event(s).",
        f"{intelligence.get('malicious_indicator_count', 0)} source IP(s) matched the local indicator list.",
        "MITRE ATT&CK rule matches: "
        + (", ".join(f"{t['technique_id']} {t['name']}" for t in techniques) if techniques else "none")
        + ".",
    ]

    executive_summary = (
        f"Incident '{title}' has risk score {score}/100 ({severity}). "
        f"{detections.get('summary', '')} {deception.get('summary', '')} "
        f"{intelligence.get('summary', '')}"
    )

    return {
        "report_id": str(uuid.uuid4()),
        "title": f"Incident report: {title}",
        "executive_summary": executive_summary,
        "risk_score": score,
        "severity": severity,
        "confidence": risk.get("confidence"),
        "key_findings": key_findings,
        "timeline": investigation.get("timeline", []),
        "mitre_techniques": [
            {"technique_id": t["technique_id"], "name": t["name"], "evidence_count": t["evidence_count"]}
            for t in techniques
        ],
        "recommended_actions": [
            {"action": a["action"], "target": a["target"], "impact": a["impact"], "requires_approval": a["requires_approval"]}
            for a in actions
        ],
        "errors": errors,
        "limitations": [
            "Deterministic rule-based agent output. Optional Gemini analysis status is recorded in the AI section.",
            "All telemetry is treated as untrusted data.",
            "MITRE ATT&CK mappings are rule-based hypotheses, not confirmed attribution.",
            "Low-impact rate limits are auto-enforced on the protected website application layer; high-impact actions need human approval.",
        ],
        "generated_at": utc_now_iso(),
        "generated_by": "ARMAR Defense Agent (deterministic template)",
    }


def defense_node(state: dict[str, Any]) -> dict[str, Any]:
    approval_threshold = get_settings().approval_threshold
    detections = state.get("detections", {})
    deception = state.get("deception", {})
    investigation = state.get("investigation", {})
    intelligence = state.get("intelligence", {})
    risk = state.get("risk", {})
    errors = state.get("errors", [])

    actions = recommend_actions(risk, intelligence, investigation, approval_threshold)
    requires_approval = any(action["requires_approval"] for action in actions)

    response = {
        "status": "pending_approval" if requires_approval else "recommended",
        "requires_approval": requires_approval,
        "recommended_actions": actions,
        "executed_actions": [],
        "approval_policy": f"High-impact actions need human approval. Low-impact rate limits are auto-enforced. Approval threshold: score >= {approval_threshold}.",
        "note": "The Defense Agent recommends actions. Low-impact rate limits are enforced at the protected website automatically; high-impact actions wait for human approval.",
    }

    report = build_report(
        state.get("title") or "Untitled incident",
        detections,
        deception,
        investigation,
        intelligence,
        risk,
        actions,
        errors,
    )

    summary = (
        f"{len(actions)} action(s) recommended; "
        f"{sum(1 for a in actions if a['requires_approval'])} need human approval; "
        f"{sum(1 for a in actions if not a['requires_approval'] and a['action'] == 'rate_limit_source_ip')} low-impact rate-limit action(s) eligible for auto-enforcement on the protected website."
    )
    return {
        "response": response,
        "report": report,
        "requires_approval": requires_approval,
        "trace": [trace_entry(AGENT, "recommend_and_report", summary)],
    }
