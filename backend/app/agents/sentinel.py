"""Sentinel Agent: monitoring and threat detection.

MVP role: combine the Monitoring Agent and Detection Agent duties.
Prototype logic: deterministic rules over normalized events. No LLM.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .common import trace_entry

AGENT = "Sentinel Agent"

AUTH_FAILURE_TYPES = {"auth_failure", "login_failed", "ssh_auth_failed", "brute_force"}

# Event type -> suspicious pattern group. Extend this table as rules grow.
SUSPICIOUS_EVENT_TYPES: dict[str, str] = {
    "port_scan": "network_scanning",
    "sql_injection_attempt": "web_exploit_attempt",
    "xss_attempt": "web_exploit_attempt",
    "path_traversal_attempt": "path_traversal",
    "command_injection_attempt": "command_injection",
    "idor_attempt": "broken_access_control",
    "insecure_upload": "insecure_file_upload",
    "rate_limit_exceeded": "excessive_requests",
    "security_misconfiguration_probe": "security_misconfiguration",
    "directory_probe": "network_scanning",
    "weak_credential_policy": "credential_attack",
    "brute_force": "credential_attack",
    "credential_stuffing": "credential_attack",
    "decoy_login_attempt": "deception_interaction",
    "decoy_login_success": "deception_interaction",
    "decoy_data_access": "deception_interaction",
    "decoy_portal_view": "deception_interaction",
    "decoy_ssh_connect": "deception_interaction",
}

AUTH_FAILURE_THRESHOLD = 3


def detect(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Count event types and group suspicious events into patterns."""
    type_counts: dict[str, int] = defaultdict(int)
    source_ips: set[str] = set()
    assets: set[str] = set()
    auth_failure_count = 0
    pattern_groups: dict[str, dict[str, Any]] = {}

    for event in events:
        event_type = event.get("event_type") or "unknown"
        type_counts[event_type] += 1
        ip = event.get("source_ip")
        if ip:
            source_ips.add(ip)
        asset = event.get("asset")
        if asset:
            assets.add(asset)

        if event_type in AUTH_FAILURE_TYPES:
            auth_failure_count += 1

        pattern = SUSPICIOUS_EVENT_TYPES.get(event_type)
        if pattern:
            group = pattern_groups.setdefault(
                pattern,
                {"pattern": pattern, "event_types": set(), "count": 0, "source_ips": set()},
            )
            group["event_types"].add(event_type)
            group["count"] += 1
            if ip:
                group["source_ips"].add(ip)

    suspicious_patterns = [
        {
            "pattern": group["pattern"],
            "event_types": sorted(group["event_types"]),
            "count": group["count"],
            "source_ips": sorted(group["source_ips"]),
        }
        for group in sorted(pattern_groups.values(), key=lambda g: g["pattern"])
    ]

    anomalous = bool(suspicious_patterns) or auth_failure_count >= AUTH_FAILURE_THRESHOLD

    summary = (
        f"{len(events)} event(s) from {len(source_ips)} source IP(s); "
        f"{auth_failure_count} authentication failure(s); "
        f"{len(suspicious_patterns)} suspicious pattern group(s)."
    )

    return {
        "event_count": len(events),
        "event_types": dict(sorted(type_counts.items())),
        "auth_failure_count": auth_failure_count,
        "suspicious_patterns": suspicious_patterns,
        "source_ips": sorted(source_ips),
        "assets": sorted(assets),
        "anomalous": anomalous,
        "summary": summary,
    }


def sentinel_node(state: dict[str, Any]) -> dict[str, Any]:
    detections = detect(state.get("raw_events", []))
    return {
        "detections": detections,
        "trace": [trace_entry(AGENT, "monitor_and_detect", detections["summary"])],
    }
