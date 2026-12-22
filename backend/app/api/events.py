"""Live event ingestion route with quarantine support for malformed rows (FR-001)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import QuarantinedEvent
from ..redaction import sanitize_payload
from ..schemas import SecurityEvent
from ..services.audit_service import record_audit
from ..services.incident_service import ingest_decoy_event

router = APIRouter(prefix="/events", tags=["events"])


def require_decoy_key(x_decoy_key: str | None = Header(default=None)) -> None:
    """Reject requests that do not carry the shared decoy key."""
    expected = get_settings().armar_decoy_key
    if not x_decoy_key or x_decoy_key != expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid decoy key")


@router.post("/ingest", dependencies=[Depends(require_decoy_key)])
async def ingest_events(request: Request, db: Session = Depends(get_db)) -> dict:
    """Ingest captured decoy events, quarantining invalid rows without dropping valid ones."""
    try:
        body: Any = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON body") from exc

    raw_events = body.get("events") if isinstance(body, dict) else None
    if not isinstance(raw_events, list) or not (1 <= len(raw_events) <= 50):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Body must contain an 'events' list with 1 to 50 records.",
        )

    results = []
    quarantined = 0
    for item in raw_events:
        try:
            event = SecurityEvent.model_validate(item)
        except ValidationError as exc:
            quarantined += 1
            preview = json.dumps(sanitize_payload(item), default=str)[:400]
            q_row = QuarantinedEvent(
                quarantine_id=f"qrn_{uuid.uuid4().hex[:14]}",
                reason=exc.errors()[0].get("msg", "schema validation error")[:280],
                source=str(item.get("source", "unknown"))[:100] if isinstance(item, dict) else "unknown",
                payload_preview=preview,
            )
            db.add(q_row)
            record_audit(
                db,
                actor_id="decoy-service",
                actor_role="sensor",
                event_type="event_quarantined",
                outcome="quarantined",
                details={"quarantine_id": q_row.quarantine_id, "reason": q_row.reason},
            )
            db.commit()
            continue

        incident = await ingest_decoy_event(db, event, source_mode="live_lab")
        results.append(
            {
                "incident_id": incident.id,
                "status": incident.status,
                "risk_score": incident.risk_score,
                "risk_severity": incident.risk_severity,
            }
        )

    return {"ingested": len(results), "quarantined": quarantined, "incidents": results}
