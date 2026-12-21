"""Incident routes."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Incident
from ..schemas import ApprovalDecision, IncidentCreate, IncidentListItem, IncidentResponse, SecurityEvent
from ..services.incident_service import ApprovalError, decide_approval, run_incident_pipeline
from ..simulated_events import SIMULATED_EVENTS

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)) -> Incident:
    """Run the five-agent workflow on submitted security events."""
    return await run_incident_pipeline(
        db,
        title=payload.title or "Untitled incident",
        events=payload.events,
        source="api",
    )


@router.post("/simulate", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def simulate_incident(db: Session = Depends(get_db)) -> Incident:
    """Run the workflow on built-in SIMULATED events. For demos and testing only."""
    events = [SecurityEvent.model_validate(item) for item in SIMULATED_EVENTS]
    return await run_incident_pipeline(
        db,
        title="Simulated: decoy portal credential attack",
        events=events,
        source="simulated",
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
) -> Incident:
    """Record a human decision for an incident that is waiting for approval."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    try:
        return await decide_approval(db, incident, payload.decision, payload.note)
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
