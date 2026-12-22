"""Grounded AI Assistant chat & reasoning endpoint (Gemini live + deterministic fallback)."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Incident
from ..schemas import AssistantChatRequest
from ..services.assistant_service import answer_question
from ..services.decoy_service import list_traps
from ..services.gemini_service import ask_gemini_grounded

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.post("/chat")
def assistant_chat(payload: AssistantChatRequest, db: Session = Depends(get_db)) -> dict:
    incident = None
    if payload.incident_id:
        incident = db.get(Incident, payload.incident_id)
    if incident is None:
        incident = db.scalar(select(Incident).order_by(Incident.created_at.desc()).limit(1))

    # Try real Gemini inference if configured
    gemini_reply = ask_gemini_grounded(db, payload.message, incident)
    if gemini_reply is not None:
        evidence_ids = [
            str(e.get("event_id") or f"evt-{idx+1}")
            for idx, e in enumerate((incident.raw_events if incident else [])[:8])
        ]
        return {
            **gemini_reply,
            "incident_id": incident.id if incident else None,
            "evidence_refs": evidence_ids,
            "facts": [f"risk_score={incident.risk_score}" if incident else "no_incident"],
            "unknowns": ["All telemetry treated as untrusted data; verify findings against evidence timeline."],
        }

    total = db.scalar(select(func.count(Incident.id))) or 0
    traps = list_traps(db)
    armed = sum(1 for t in traps if t["status"] == "armed")
    return answer_question(payload.message, incident, int(total), armed)
