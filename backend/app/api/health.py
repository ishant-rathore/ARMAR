"""Health check route."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import AuditLog, ConnectedWebsite, Incident, QuarantinedEvent, SimulatedAction
from ..services.decoy_service import list_traps
from ..services.gemini_service import get_ai_status

router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    traps = list_traps(db)
    ai = get_ai_status(db)
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.app_env,
        "policy_version": settings.policy_version,
        "source_mode": settings.default_source_mode,
        "simulation_only": False,
        "enforcement_scope": "isolated_test_lab_only",
        "llm_configured": bool(settings.openai_api_key or ai["has_key"]),
        "gemini_configured": ai["has_key"],
        "gemini_status": ai["connection_status"],
        "gemini_model": ai["model"],
        "counts": {
            "incidents": int(db.scalar(select(func.count(Incident.id))) or 0),
            "audit_entries": int(db.scalar(select(func.count(AuditLog.audit_id))) or 0),
            "simulated_actions": int(db.scalar(select(func.count(SimulatedAction.action_id))) or 0),
            "quarantined_events": int(db.scalar(select(func.count(QuarantinedEvent.quarantine_id))) or 0),
            "websites_total": int(db.scalar(select(func.count(ConnectedWebsite.site_id))) or 0),
            "traps_total": len(traps),
            "traps_armed": sum(1 for t in traps if t["status"] == "armed"),
        },
    }
