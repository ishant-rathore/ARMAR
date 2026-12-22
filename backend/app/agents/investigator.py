"""Investigator Agent: incident investigation and behavioral analysis.

Builds a timeline from the events and matches observed event types against
a small MITRE ATT&CK rule table. Every match lists the evidence it is based on.
Mappings are rule-based hypotheses, not confirmed attribution.
"""

from __future__ import annotations

from typing import Any

from .common import trace_entry

AGENT = "Investigator Agent"

# Rule table: technique is reported only when enough matching events exist.
TECHNIQUE_RULES: list[dict[str, Any]] = [
    {
        "id": "T1110",
        "name": "Brute Force",
        "event_types": {"auth_failure", "login_failed", "ssh_auth_failed", "credential_stuffing", "brute_force"},
        "min_events": 1,
    },
    {
        "id": "T1595",
        "name": "Active Scanning",
        "event_types": {"port_scan", "security_misconfiguration_probe", "directory_probe"},
        "min_events": 1,
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "event_types": {"sql_injection_attempt", "xss_attempt", "path_traversal_attempt", "command_injection_attempt", "insecure_upload"},
        "min_events": 1,
    },
    {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "event_types": {"path_traversal_attempt"},
        "min_events": 1,
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "event_types": {"command_injection_attempt"},
        "min_events": 1,
    },
    {
        "id": "T1499",
        "name": "Endpoint Denial of Service",
        "event_types": {"rate_limit_exceeded"},
        "min_events": 1,
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "event_types": {"decoy_login_success", "idor_attempt"},
        "min_events": 1,
    },
    {
        "id": "T1213",
        "name": "Data from Information Repositories",
        "event_types": {"decoy_data_access"},
        "min_events": 1,
    },
]

IMPACT_EXPLOIT_EVENT_TYPES = {
    "decoy_login_success",
    "decoy_data_access",
    "sql_injection_attempt",
    "xss_attempt",
    "path_traversal_attempt",
    "command_injection_attempt",
    "idor_attempt",
    "insecure_upload",
    "brute_force",
}


def _describe(event: dict[str, Any]) -> str:
    parts = [str(event.get("event_type") or "unknown_event")]
    if event.get("asset"):
        parts.append(f"on {event['asset']}")
    if event.get("source_ip"):
        parts.append(f"from {event['source_ip']}")
    if event.get("user"):
        parts.append(f"as user '{event['user']}'")
    parts.append(f"via {event.get('source') or 'unknown source'}")
    return " ".join(parts)


def investigate(events: list[dict[str, Any]], detections: dict[str, Any], deception: dict[str, Any]) -> dict[str, Any]:
    ordered = sorted(events, key=lambda event: str(event.get("timestamp") or ""))

    timeline: list[dict[str, Any]] = []
    for step, event in enumerate(ordered, start=1):
        timeline.append(
            {
                "step": step,
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "asset": event.get("asset"),
                "source_ip": event.get("source_ip"),
                "user": event.get("user"),
                "description": _describe(event),
            }
        )

    techniques: list[dict[str, Any]] = []
    for rule in TECHNIQUE_RULES:
        matches = [item for item in timeline if item["event_type"] in rule["event_types"]]
        if len(matches) < rule["min_events"]:
            continue
        techniques.append(
            {
                "technique_id": rule["id"],
                "name": rule["name"],
                "evidence_count": len(matches),
                "evidence_event_types": sorted({str(item["event_type"]) for item in matches}),
                "evidence_steps": [item["step"] for item in matches],
                "first_seen": matches[0]["timestamp"],
                "last_seen": matches[-1]["timestamp"],
                "basis": "Rule-based match on observed event types. Hypothesis, not confirmed attribution.",
            }
        )

    # Simple, transparent impact estimate from 0 to 1.
    impact = 0.0
    impact_reasons: list[str] = []
    suspicious_activity = bool(detections.get("suspicious_patterns")) or bool(
        detections.get("auth_failure_count", 0) >= 3
    )
    if suspicious_activity:
        impact += 0.25
        impact_reasons.append("Suspicious activity detected (+0.25).")
    if deception.get("interaction_count", 0) > 0:
        impact += 0.25
        impact_reasons.append("Attacker interacted with a decoy resource (+0.25).")
    if any(item["event_type"] in IMPACT_EXPLOIT_EVENT_TYPES for item in timeline):
        impact += 0.5
        impact_reasons.append("Decoy login succeeded, decoy data was accessed, or an exploit was attempted (+0.5).")
    impact = round(min(impact, 1.0), 2)

    source_ips = sorted({str(item["source_ip"]) for item in timeline if item.get("source_ip")})
    technique_text = ", ".join(f"{t['technique_id']} {t['name']}" for t in techniques) or "none"

    summary = (
        f"Reconstructed {len(timeline)} event(s) in chronological order. "
        f"MITRE ATT&CK rule matches: {technique_text}. "
        f"Potential impact: {impact}."
    )

    return {
        "timeline": timeline,
        "techniques": techniques,
        "source_ips": source_ips,
        "potential_impact": impact,
        "impact_reasons": impact_reasons,
        "summary": summary,
        "note": "MITRE ATT&CK mappings come from a small rule table and use only observed evidence.",
    }


def investigator_node(state: dict[str, Any]) -> dict[str, Any]:
    investigation = investigate(
        state.get("raw_events", []),
        state.get("detections", {}),
        state.get("deception", {}),
    )
    return {
        "investigation": investigation,
        "trace": [trace_entry(AGENT, "investigate", investigation["summary"])],
    }
