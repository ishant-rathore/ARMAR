"""Incident pipeline: run the LangGraph workflow, persist results, ingest live decoy events."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents.common import trace_entry, utc_now_iso
from ..agents.graph import get_graph
from ..config import get_settings
from ..models import Incident
from ..schemas import SecurityEvent
from ..ws_manager import manager

# Incidents in these states can still take new live decoy events.
OPEN_STATUSES = ("analyzed", "pending_approval")


class ApprovalError(Exception):
    """Raised when an incident is not waiting for an approval decision."""


def event_to_dict(event: SecurityEvent) -> dict:
    data = event.model_dump()
    data["timestamp"] = event.timestamp.isoformat()
    return data


def _run_graph(incident_id: str, title: str, source: str, events: list[dict]) -> dict:
    state = {
        "incident_id": incident_id,
        "title": title,
        "source": source,
        "raw_events": events,
        "trace": [],
        "errors": [],
    }
    return get_graph().invoke(state)


def _apply_result(incident: Incident, result: dict) -> None:
    risk = result.get("risk", {})
    response = result.get("response", {})
    incident.status = result.get("status", "analyzed")
    incident.risk_score = risk.get("score")
    incident.risk_severity = risk.get("severity")
    incident.requires_approval = bool(response.get("requires_approval", False))
    incident.approval_status = result.get("approval_status", "not_required")
    incident.raw_events = result.get("raw_events", [])
    incident.detections = result.get("detections", {})
    incident.deception = result.get("deception", {})
    incident.investigation = result.get("investigation", {})
    incident.intelligence = result.get("intelligence", {})
    incident.risk = risk
    incident.response = response
    incident.report = result.get("report", {})
    incident.trace = result.get("trace", [])
    incident.errors = result.get("errors", [])


async def run_incident_pipeline(
    db: Session,
    title: str,
    events: list[SecurityEvent],
    source: str = "api",
) -> Incident:
    """Run all five agents on the events and store a new incident."""
    incident_id = str(uuid.uuid4())
    incident = Incident(id=incident_id, title=title, source=source, status="running")

    result = _run_graph(incident_id, title, source, [event_to_dict(event) for event in events])
    _apply_result(incident, result)

    db.add(incident)
    db.commit()
    db.refresh(incident)

    await manager.broadcast(
        {
            "type": "incident_created",
            "incident_id": incident.id,
            "title": incident.title,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "risk_severity": incident.risk_severity,
        }
    )
    return incident


def _find_open_incident(db: Session, source_ip: str | None, window_minutes: int) -> Incident | None:
    """Find a recent open decoy incident that already holds events from this source IP."""
    if not source_ip:
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    recent = db.scalars(
        select(Incident)
        .where(Incident.source == "decoy")
        .where(Incident.status.in_(OPEN_STATUSES))
        .order_by(Incident.created_at.desc())
        .limit(20)
    ).all()
    for incident in recent:
        created = incident.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created is not None and created < cutoff:
            continue
        if any(event.get("source_ip") == source_ip for event in (incident.raw_events or [])):
            return incident
    return None


async def ingest_decoy_event(db: Session, event: SecurityEvent) -> Incident:
    """Add one captured decoy event to an open incident for the same source IP, or start a new one.

    The full five-agent workflow runs again on all events of the incident, so the
    risk score and the agent trace update as the attacker continues.
    """
    settings = get_settings()
    existing = _find_open_incident(db, event.source_ip, settings.decoy_event_window_minutes)

    if existing is not None:
        events = list(existing.raw_events or []) + [event_to_dict(event)]
        result = _run_graph(existing.id, existing.title, existing.source, events)
        _apply_result(existing, result)
        db.add(existing)
        db.commit()
        db.refresh(existing)

        await manager.broadcast(
            {
                "type": "incident_updated",
                "incident_id": existing.id,
                "status": existing.status,
                "risk_score": existing.risk_score,
                "risk_severity": existing.risk_severity,
            }
        )
        return existing

    incident_id = str(uuid.uuid4())
    title = f"Live decoy activity: {event.source_ip or 'unknown source'}"
    incident = Incident(id=incident_id, title=title, source="decoy", status="running")

    result = _run_graph(incident_id, title, "decoy", [event_to_dict(event)])
    _apply_result(incident, result)

    db.add(incident)
    db.commit()
    db.refresh(incident)

    await manager.broadcast(
        {
            "type": "incident_created",
            "incident_id": incident.id,
            "title": incident.title,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "risk_severity": incident.risk_severity,
        }
    )
    return incident


async def decide_approval(
    db: Session,
    incident: Incident,
    decision: str,
    note: str | None = None,
) -> Incident:
    """Record a human approval decision. No defensive action is executed."""
    if incident.approval_status != "pending":
        raise ApprovalError("Incident is not waiting for approval.")

    approved = decision == "approve"
    now = utc_now_iso()
    incident.approval_status = "approved" if approved else "rejected"
    incident.status = "approved" if approved else "dismissed"

    response = dict(incident.response or {})
    response["approval"] = {
        "decision": incident.approval_status,
        "decided_at": now,
        "decided_by": "analyst (no authentication in skeleton)",
        "note": note,
        "executed_actions": [],
        "note_execution": "Decision recorded only. No action is executed in this skeleton.",
    }
    incident.response = response

    if approved:
        summary = "Analyst approved the recommended actions. Decision recorded. Execution is not implemented."
    else:
        summary = "Analyst dismissed the recommended actions. Decision recorded."
    incident.trace = list(incident.trace or []) + [
        trace_entry("Orchestrator", "approval_decision", summary)
    ]

    db.add(incident)
    db.commit()
    db.refresh(incident)

    await manager.broadcast(
        {
            "type": "incident_updated",
            "incident_id": incident.id,
            "status": incident.status,
            "approval_status": incident.approval_status,
        }
    )
    return incident
