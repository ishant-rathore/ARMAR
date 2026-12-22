"""Explainable 0-100 risk scoring for ARMAR.

Rules:
- Each factor is normalized to 0..1, then multiplied by its weight.
- Default weights sum to 100, so the score is 0..100.
- No LLM is used. The same inputs always give the same score.
- Every result includes a per-factor breakdown, policy_version, and evidence coverage.

Severity bands: 0-29 Low, 30-59 Medium, 60-79 High, 80-100 Critical.
"""

from __future__ import annotations

from dataclasses import dataclass, field

POLICY_VERSION = "v0.1"

SEVERITY_BANDS: tuple[tuple[int, str], ...] = (
    (30, "Low"),
    (60, "Medium"),
    (80, "High"),
    (101, "Critical"),
)


def severity_for(score: int) -> str:
    """Map a 0-100 score to a severity label."""
    for upper_bound, label in SEVERITY_BANDS:
        if score < upper_bound:
            return label
    return "Critical"


@dataclass(frozen=True)
class RiskConfig:
    """Configurable weights and caps. Change these, not the formula."""

    weights: dict[str, int] = field(
        default_factory=lambda: {
            "interaction_frequency": 10,
            "auth_failures": 15,
            "suspicious_patterns": 15,
            "deception_access": 25,
            "threat_intel": 20,
            "asset_criticality": 10,
            "potential_impact": 5,
        }
    )
    caps: dict[str, int] = field(
        default_factory=lambda: {
            "event_count": 20,
            "auth_failures": 5,
            "suspicious_patterns": 4,
            "deception_interactions": 2,
            "malicious_indicators": 1,
        }
    )
    asset_criticality: dict[str, float] = field(
        default_factory=lambda: {
            "low": 0.25,
            "medium": 0.5,
            "high": 0.75,
            "critical": 1.0,
        }
    )

    def __post_init__(self) -> None:
        total = sum(self.weights.values())
        if total != 100:
            raise ValueError(f"Risk weights must sum to 100, got {total}")


DEFAULT_RISK_CONFIG = RiskConfig()


@dataclass(frozen=True)
class RiskInputs:
    """Evidence summary used as scoring input. All counts come from telemetry."""

    event_count: int = 0
    auth_failure_count: int = 0
    suspicious_pattern_count: int = 0
    deception_interaction_count: int = 0
    malicious_indicator_count: int = 0
    asset_criticality: float = 0.5
    potential_impact: float = 0.0


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def _ratio(value: float, cap: float) -> float:
    return _clamp(value / cap) if cap > 0 else 0.0


def _confidence_label(confidence: float) -> str:
    if confidence >= 0.8:
        return "High"
    if confidence >= 0.5:
        return "Medium"
    return "Low"


def score_risk(inputs: RiskInputs, config: RiskConfig = DEFAULT_RISK_CONFIG) -> dict:
    """Return the score, severity, confidence, coverage and a full breakdown."""
    caps = config.caps
    factors = [
        {
            "factor": "interaction_frequency",
            "raw": inputs.event_count,
            "normalized": _ratio(inputs.event_count, caps["event_count"]),
            "reason": f"{inputs.event_count} events observed; {caps['event_count']} events reach full score.",
        },
        {
            "factor": "auth_failures",
            "raw": inputs.auth_failure_count,
            "normalized": _ratio(inputs.auth_failure_count, caps["auth_failures"]),
            "reason": f"{inputs.auth_failure_count} authentication failures; {caps['auth_failures']} reach full score.",
        },
        {
            "factor": "suspicious_patterns",
            "raw": inputs.suspicious_pattern_count,
            "normalized": _ratio(inputs.suspicious_pattern_count, caps["suspicious_patterns"]),
            "reason": f"{inputs.suspicious_pattern_count} distinct suspicious pattern group(s); {caps['suspicious_patterns']} reach full score.",
        },
        {
            "factor": "deception_access",
            "raw": inputs.deception_interaction_count,
            "normalized": _ratio(inputs.deception_interaction_count, caps["deception_interactions"]),
            "reason": f"{inputs.deception_interaction_count} interaction(s) with decoy resources; {caps['deception_interactions']} reach full score.",
        },
        {
            "factor": "threat_intel",
            "raw": inputs.malicious_indicator_count,
            "normalized": _ratio(inputs.malicious_indicator_count, caps["malicious_indicators"]),
            "reason": f"{inputs.malicious_indicator_count} source IP(s) matched the indicator list; {caps['malicious_indicators']} reach full score.",
        },
        {
            "factor": "asset_criticality",
            "raw": inputs.asset_criticality,
            "normalized": _clamp(inputs.asset_criticality),
            "reason": f"Highest asset criticality in the incident: {inputs.asset_criticality:.2f} (0 = low, 1 = critical).",
        },
        {
            "factor": "potential_impact",
            "raw": inputs.potential_impact,
            "normalized": _clamp(inputs.potential_impact),
            "reason": f"Estimated impact from the investigation: {inputs.potential_impact:.2f} (0 = none, 1 = severe).",
        },
    ]

    breakdown: list[dict] = []
    total = 0.0
    unknown_factors: list[str] = []
    assessed_weight = 0
    for factor in factors:
        weight = config.weights[factor["factor"]]
        normalized = round(factor["normalized"], 3)
        points = round(weight * normalized, 2)
        total += points
        if factor["factor"] == "threat_intel" and inputs.malicious_indicator_count == 0:
            unknown_factors.append("external_reputation_feed_not_configured")
        else:
            assessed_weight += weight
        breakdown.append(
            {
                **factor,
                "normalized": normalized,
                "weight": weight,
                "points": points,
            }
        )

    score = max(0, min(100, int(round(total))))
    active_factors = sum(1 for item in breakdown if item["normalized"] > 0)
    confidence = round(min(1.0, 0.4 + 0.1 * active_factors), 2)
    coverage = round(assessed_weight / 100.0, 2)

    return {
        "score": score,
        "severity": severity_for(score),
        "confidence": confidence,
        "confidence_label": _confidence_label(confidence),
        "coverage": coverage,
        "policy_version": POLICY_VERSION,
        "unknown_factors": unknown_factors,
        "breakdown": breakdown,
        "method": "Weighted sum of normalized factors. Deterministic, no LLM.",
        "bands": {"Low": "0-29", "Medium": "30-59", "High": "60-79", "Critical": "80-100"},
    }
