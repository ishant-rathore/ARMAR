"""Deception Agent: honeypot and decoy management.

MVP role: identify and structure interactions captured in isolated decoy
resources. The decoy services themselves are not part of this skeleton.

Safety note: decoys must only hold synthetic credentials and synthetic data.
"""

from __future__ import annotations

from typing import Any

from .common import trace_entry

AGENT = "Deception Agent"

DECOY_EVENT_TYPES = {
    "decoy_login_attempt",
    "decoy_login_success",
    "decoy_data_access",
    "decoy_portal_view",
    "decoy_ssh_connect",
}
DECOY_SOURCE_PREFIXES = ("honeypot-", "decoy-")


def is_decoy_event(event: dict[str, Any]) -> bool:
    detail = event.get("detail") or {}
    return (
        event.get("event_type") in DECOY_EVENT_TYPES
        or detail.get("is_decoy") is True
        or str(event.get("source", "")).startswith(DECOY_SOURCE_PREFIXES)
    )


def capture(events: list[dict[str, Any]]) -> dict[str, Any]:
    interactions: list[dict[str, Any]] = []
    for event in events:
        if not is_decoy_event(event):
            continue
        interactions.append(
            {
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "source": event.get("source"),
                "asset": event.get("asset"),
                "source_ip": event.get("source_ip"),
                "user": event.get("user"),
            }
        )

    interactions.sort(key=lambda item: str(item.get("timestamp") or ""))

    decoy_resources = sorted({str(item["asset"]) for item in interactions if item.get("asset")})
    source_ips = sorted({str(item["source_ip"]) for item in interactions if item.get("source_ip")})
    users_tried = sorted({str(item["user"]) for item in interactions if item.get("user")})
    successful_logins = sum(1 for item in interactions if item["event_type"] == "decoy_login_success")
    data_access = sum(1 for item in interactions if item["event_type"] == "decoy_data_access")

    if interactions:
        summary = (
            f"{len(interactions)} interaction(s) with {len(decoy_resources)} decoy resource(s) "
            f"from {len(source_ips)} source IP(s); {successful_logins} decoy login(s) succeeded; "
            f"{data_access} decoy data access event(s)."
        )
    else:
        summary = "No interaction with deceptive resources captured."

    return {
        "interaction_count": len(interactions),
        "decoy_resources": decoy_resources,
        "source_ips": source_ips,
        "users_tried": users_tried,
        "successful_logins": successful_logins,
        "data_access_events": data_access,
        "interactions": interactions,
        "summary": summary,
    }


def deception_node(state: dict[str, Any]) -> dict[str, Any]:
    deception = capture(state.get("raw_events", []))
    return {
        "deception": deception,
        "trace": [trace_entry(AGENT, "capture_decoy_interactions", deception["summary"])],
    }
