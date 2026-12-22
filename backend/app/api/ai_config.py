"""Gemini API Configuration routes under /api/settings/ai (Module E)."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..auth import Actor, require_permission
from ..database import get_db
from ..services.audit_service import record_audit
from ..services.gemini_service import (
    delete_ai_key,
    get_ai_status,
    save_ai_config,
    test_gemini_connection,
)

router = APIRouter(prefix="/settings/ai", tags=["ai-config"])


class AIConfigUpdate(BaseModel):
    api_key: str | None = Field(default=None, max_length=256)
    model: str | None = Field(default=None, max_length=80)


@router.get("")
def read_ai_config(db: Session = Depends(get_db)) -> dict:
    """Return masked Gemini configuration status (never exposes raw API key)."""
    return get_ai_status(db)


@router.post("")
def update_ai_config(
    payload: AIConfigUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("admin")),
) -> dict:
    status_info = save_ai_config(db, api_key=payload.api_key, model=payload.model)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="ai_config_updated",
        outcome="saved",
        details={"provider": "google_gemini", "model": status_info["model"], "key_updated": bool(payload.api_key)},
        commit=True,
    )
    return status_info


@router.post("/test")
def test_ai_config(
    payload: AIConfigUpdate | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("admin")),
) -> dict:
    res = test_gemini_connection(
        db,
        override_key=payload.api_key if payload else None,
        override_model=payload.model if payload else None,
    )
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="ai_connection_tested",
        outcome=res["status"],
        details={"provider": "google_gemini", "ok": res["ok"], "model": res.get("model")},
        commit=True,
    )
    return res


@router.delete("")
def remove_ai_key(
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("admin")),
) -> dict:
    status_info = delete_ai_key(db)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="ai_key_removed",
        outcome="removed",
        details={"provider": "google_gemini"},
        commit=True,
    )
    return status_info
