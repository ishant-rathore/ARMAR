"""Focused checks for the risk scoring and the five-agent graph."""

from app.agents.graph import get_graph
from app.risk.scoring import RiskInputs, score_risk, severity_for
from app.simulated_events import SIMULATED_EVENTS

AGENT_NAMES = [
    "Sentinel Agent",
    "Deception Agent",
    "Investigator Agent",
    "Intelligence Agent",
    "Defense Agent",
]


def test_severity_bands():
    assert severity_for(0) == "Low"
    assert severity_for(29) == "Low"
    assert severity_for(30) == "Medium"
    assert severity_for(59) == "Medium"
    assert severity_for(60) == "High"
    assert severity_for(79) == "High"
    assert severity_for(80) == "Critical"
    assert severity_for(100) == "Critical"


def test_score_is_reproducible_and_explainable():
    inputs = RiskInputs(
        event_count=10,
        auth_failure_count=4,
        suspicious_pattern_count=3,
        deception_interaction_count=3,
        malicious_indicator_count=1,
        asset_criticality=0.75,
        potential_impact=1.0,
    )
    first = score_risk(inputs)
    second = score_risk(inputs)

    assert first == second
    assert 0 <= first["score"] <= 100
    assert sum(item["weight"] for item in first["breakdown"]) == 100
    assert abs(sum(item["points"] for item in first["breakdown"]) - first["score"]) <= 0.51
    assert first["severity"] == severity_for(first["score"])


def test_no_evidence_gives_low_score():
    result = score_risk(RiskInputs(asset_criticality=0.0))
    assert result["score"] == 0
    assert result["severity"] == "Low"


def test_graph_runs_end_to_end_on_simulated_events():
    state = {
        "incident_id": "test-incident",
        "title": "Simulated test",
        "source": "simulated",
        "raw_events": [dict(event) for event in SIMULATED_EVENTS],
        "trace": [],
        "errors": [],
    }
    result = get_graph().invoke(state)

    assert result["errors"] == []
    agents_in_trace = {entry["agent"] for entry in result["trace"]}
    for name in AGENT_NAMES:
        assert name in agents_in_trace

    assert result["deception"]["interaction_count"] == 3
    assert result["risk"]["score"] >= 80
    assert result["risk"]["severity"] == "Critical"
    assert result["requires_approval"] is True
    assert result["status"] == "pending_approval"

    # The skeleton recommends actions but never executes them.
    assert result["response"]["executed_actions"] == []
    assert result["response"]["recommended_actions"]
    assert result["report"]["risk_score"] == result["risk"]["score"]
