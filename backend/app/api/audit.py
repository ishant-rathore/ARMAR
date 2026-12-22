"""Append-only audit trail and quarantine inspection routes (FR-017, FR-001)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import QuarantinedEvent
from ..services.audit_service import list_audit

router = APIRouter(tags=["audit"])


@router.get("/audit")
def get_audit_log(
    incident_id: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    """Read-only append-only audit history. No edit or delete endpoints exist."""
    entries = list_audit(db, incident_id=incident_id, actor_id=actor_id, event_type=event_type, limit=limit)
    return {"entries": entries, "count": len(entries), "immutable_note": "Append-only application audit log."}


@router.get("/quarantine")
def get_quarantined_events(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.scalars(
        select(QuarantinedEvent).order_by(QuarantinedEvent.received_at.desc()).limit(limit)
    ).all()
    return {
        "count": len(rows),
        "items": [
            {
                "quarantine_id": r.quarantine_id,
                "received_at": r.received_at.isoformat() if r.received_at else None,
                "reason": r.reason,
                "source": r.source,
                "payload_preview": r.payload_preview,
            }
            for r in rows
        ],
    }
