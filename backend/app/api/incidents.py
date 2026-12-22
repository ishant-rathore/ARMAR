"""Incident routes: CRUD, replay fixtures, RBAC approvals, notes, and Markdown report export."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import Actor, get_optional_actor, require_permission
from ..database import get_db
from ..models import Incident, SimulatedAction
from ..schemas import (
    ApprovalDecision,
    IncidentCreate,
    IncidentListItem,
    IncidentNoteCreate,
    IncidentResponse,
    SecurityEvent,
)
from ..services.incident_service import (
    ApprovalError,
    add_incident_note,
    decide_approval,
    refresh_action_expiries,
    run_incident_pipeline,
)
from ..services.report_service import render_markdown_report
from ..simulated_events import BENIGN_CONTROL_EVENTS, SIMULATED_EVENTS

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_optional_actor),
) -> Incident:
    """Run the five-agent workflow on submitted security events."""
    return await run_incident_pipeline(
        db,
        title=payload.title or "Untitled incident",
        events=payload.events,
        source="api",
        source_mode="replay",
        actor_id=actor.user_id,
        actor_role=actor.role,
    )


@router.post("/simulate", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def simulate_incident(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_optional_actor),
) -> Incident:
    """Run the workflow on built-in SIMULATED replay events. For demos and testing only."""
    events = [SecurityEvent.model_validate(item) for item in SIMULATED_EVENTS]
    return await run_incident_pipeline(
        db,
        title="Simulated: decoy portal credential attack",
        events=events,
        source="simulated",
        source_mode="replay",
        actor_id=actor.user_id,
        actor_role=actor.role,
    )


@router.post("/replay-benign", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def replay_benign_control(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_optional_actor),
) -> Incident:
    """Run the workflow on a benign control fixture (AC-02: should stay Low, no alert)."""
    events = [SecurityEvent.model_validate(item) for item in BENIGN_CONTROL_EVENTS]
    return await run_incident_pipeline(
        db,
        title="Replay control: routine lab maintenance (benign)",
        events=events,
        source="simulated",
        source_mode="replay",
        actor_id=actor.user_id,
        actor_role=actor.role,
    )


@router.get("", response_model=list[IncidentListItem])
def list_incidents(
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[Incident]:
    return list(db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(limit)).all())


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(incident_id: str, db: Session = Depends(get_db)) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


@router.post("/{incident_id}/approval", response_model=IncidentResponse)
async def decide_incident_approval(
    incident_id: str,
    payload: ApprovalDecision,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("approve")),
) -> Incident:
    """Authenticated approver/admin decision bound to case_version."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    try:
        return await decide_approval(
            db,
            incident,
            payload.decision,
            payload.note,
            actor_id=actor.user_id,
            actor_role=actor.role,
            expected_case_version=payload.case_version,
            ttl_seconds=payload.ttl_seconds,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/{incident_id}/notes", response_model=IncidentResponse)
def post_incident_note(
    incident_id: str,
    payload: IncidentNoteCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("annotate")),
) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return add_incident_note(db, incident, payload.note, payload.category, actor.user_id, actor.role)


@router.get("/{incident_id}/report")
def get_incident_report_json(incident_id: str, db: Session = Depends(get_db)) -> dict:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    actions = list(
        db.scalars(select(SimulatedAction).where(SimulatedAction.incident_id == incident_id)).all()
    )
    refresh_action_expiries(db, actions)
    markdown = render_markdown_report(incident, actions)
    return {
        "incident_id": incident.id,
        "case_version": incident.case_version,
        "source_mode": incident.source_mode,
        "simulation_only": True,
        "report": incident.report or {},
        "markdown": markdown,
    }


@router.get("/{incident_id}/report/markdown", response_class=PlainTextResponse)
def get_incident_report_markdown(incident_id: str, db: Session = Depends(get_db)) -> PlainTextResponse:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    actions = list(
        db.scalars(select(SimulatedAction).where(SimulatedAction.incident_id == incident_id)).all()
    )
    refresh_action_expiries(db, actions)
    markdown = render_markdown_report(incident, actions)
    return PlainTextResponse(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="armar-report-{incident.id[:8]}.md"'},
    )
