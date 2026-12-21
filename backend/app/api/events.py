"""Live event ingestion route. Used by the decoy service."""

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..schemas import DecoyEventBatch
from ..services.incident_service import ingest_decoy_event

router = APIRouter(prefix="/events", tags=["events"])


def require_decoy_key(x_decoy_key: str | None = Header(default=None)) -> None:
    """Reject requests that do not carry the shared decoy key."""
    expected = get_settings().armar_decoy_key
    if not x_decoy_key or x_decoy_key != expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid decoy key")


@router.post("/ingest", dependencies=[Depends(require_decoy_key)])
async def ingest_events(payload: DecoyEventBatch, db: Session = Depends(get_db)) -> dict:
    """Ingest captured decoy events and run the workflow.

    Events from the same source IP join one open incident. Each new event
    re-runs the five agents, so the risk score updates live.
    """
    results = []
    for event in payload.events:
        incident = await ingest_decoy_event(db, event)
        results.append(
            {
                "incident_id": incident.id,
                "status": incident.status,
                "risk_score": incident.risk_score,
                "risk_severity": incident.risk_severity,
            }
        )
    return {"ingested": len(results), "incidents": results}
