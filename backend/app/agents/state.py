"""Shared incident state passed between LangGraph nodes.

Lists that must accumulate across nodes use the _append reducer.
"""

from __future__ import annotations

from typing import Annotated, Any, TypedDict


def _append(existing: list | None, new: list | None) -> list:
    return (existing or []) + (new or [])


class IncidentState(TypedDict, total=False):
    incident_id: str
    title: str
    source: str

    # Input
    raw_events: list[dict[str, Any]]

    # Agent outputs (each is structured input for the next stage)
    detections: dict[str, Any]  # Sentinel Agent
    deception: dict[str, Any]  # Deception Agent
    investigation: dict[str, Any]  # Investigator Agent
    intelligence: dict[str, Any]  # Intelligence Agent
    risk: dict[str, Any]  # Intelligence Agent (risk scoring)
    response: dict[str, Any]  # Defense Agent
    report: dict[str, Any]  # Defense Agent (reporting role)

    # Workflow control
    requires_approval: bool
    approval_status: str
    status: str

    # Explainability and error handling
    trace: Annotated[list[dict[str, Any]], _append]
    errors: Annotated[list[str], _append]
