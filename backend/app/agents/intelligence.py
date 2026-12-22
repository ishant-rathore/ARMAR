"""Intelligence Agent: threat intelligence enrichment and risk assessment.

MVP role: combine the Threat Intelligence Agent and Risk Assessment Agent duties.
Enrichment uses a local sample indicator list for the prototype.
"""

from __future__ import annotations

from typing import Any

from ..risk.scoring import RiskConfig, RiskInputs, score_risk
from .common import trace_entry

AGENT = "Intelligence Agent"

# Local sample indicator list for the prototype only.
# Replace with a real threat intelligence feed later.
# IP 203.0.113.45 is in the RFC 5737 documentation range, so it is not a real host.
LOCAL_IOC_SAMPLE: dict[str, dict[str, str]] = {
    "203.0.113.45": {
        "verdict": "malicious",
        "label": "simulated scanner and credential attacker",
        "source": "local sample feed (simulated)",
        "confidence": "medium",
    },
}

# Asset name -> criticality level. Unknown assets default to medium.
ASSET_CRITICALITY_LEVELS: dict[str, str] = {
    "web-server-01": "high",
    "ssh-gateway": "medium",
    "decoy-admin-portal": "high",
    "decoy-db": "high",
    "vuln-test-lab": "high",
}
DEFAULT_ASSET_LEVEL = "medium"


def enrich_indicators(source_ips: list[str]) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    for ip in source_ips:
        match = LOCAL_IOC_SAMPLE.get(ip)
        if match:
            indicators.append({"type": "ip", "value": ip, **match})
        else:
            indicators.append(
                {
                    "type": "ip",
                    "value": ip,
                    "verdict": "unknown",
                    "label": "not in the local indicator list",
                    "source": "local sample feed (simulated)",
                    "confidence": "none",
                }
            )
    return indicators


def assess_assets(assets: list[str], config: RiskConfig) -> dict[str, Any]:
    per_asset: dict[str, str] = {}
    best_level = "low"
    best_value = 0.0
    for asset in assets:
        level = ASSET_CRITICALITY_LEVELS.get(asset, DEFAULT_ASSET_LEVEL)
        per_asset[asset] = level
        value = config.asset_criticality[level]
        if value > best_value:
            best_value = value
            best_level = level
    if not assets:
        best_level = "low"
        best_value = 0.0
    return {"level": best_level, "value": best_value, "assets": per_asset}


def intelligence_node(state: dict[str, Any]) -> dict[str, Any]:
    config = RiskConfig()
    detections = state.get("detections", {})
    deception = state.get("deception", {})
    investigation = state.get("investigation", {})

    indicators = enrich_indicators(list(detections.get("source_ips", [])))
    malicious_count = sum(1 for item in indicators if item["verdict"] == "malicious")
    asset_info = assess_assets(list(detections.get("assets", [])), config)

    inputs = RiskInputs(
        event_count=int(detections.get("event_count", 0)),
        auth_failure_count=int(detections.get("auth_failure_count", 0)),
        suspicious_pattern_count=len(detections.get("suspicious_patterns", [])),
        deception_interaction_count=int(deception.get("interaction_count", 0)),
        malicious_indicator_count=malicious_count,
        asset_criticality=float(asset_info["value"]),
        potential_impact=float(investigation.get("potential_impact", 0.0)),
    )
    risk = score_risk(inputs, config)

    summary = (
        f"{len(indicators)} indicator(s) checked; {malicious_count} matched the local indicator list. "
        f"Asset criticality: {asset_info['level']}. "
        f"Risk score {risk['score']}/100 ({risk['severity']})."
    )
    intelligence = {
        "indicators": indicators,
        "malicious_indicator_count": malicious_count,
        "asset_criticality": asset_info,
        "summary": summary,
        "note": "Unknown in the indicator list does not mean safe.",
    }
    return {
        "intelligence": intelligence,
        "risk": risk,
        "trace": [trace_entry(AGENT, "enrich_and_score", summary)],
    }
