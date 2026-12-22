"""Mock containment ledger routes (FR-013, RESP-02, RESP-03)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import Actor, require_permission
from ..database import get_db
from ..models import SimulatedAction
from ..services.incident_service import ApprovalError, refresh_action_expiries, rollback_simulated_action

router = APIRouter(prefix="/actions", tags=["actions"])


def _serialize(action: SimulatedAction) -> dict:
    return {
        "action_id": action.action_id,
        "incident_id": action.incident_id,
        "case_version": action.case_version,
        "action_type": action.action_type,
        "target": action.target,
        "ttl_seconds": action.ttl_seconds,
        "status": action.status,
        "simulation_only": action.simulation_only,
        "approved_by": action.approved_by,
        "rationale": action.rationale,
        "applied_at": action.applied_at.isoformat() if action.applied_at else None,
        "expires_at": action.expires_at.isoformat() if action.expires_at else None,
        "rolled_back_at": action.rolled_back_at.isoformat() if action.rolled_back_at else None,
        "rolled_back_by": action.rolled_back_by,
    }


@router.get("")
def list_actions(
    incident_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(SimulatedAction).order_by(SimulatedAction.applied_at.desc()).limit(limit)
    if incident_id:
        stmt = stmt.where(SimulatedAction.incident_id == incident_id)
    rows = list(db.scalars(stmt).all())
    rows = refresh_action_expiries(db, rows)
    return {
        "simulation_only": True,
        "actions": [_serialize(r) for r in rows],
        "count": len(rows),
    }


@router.post("/{action_id}/rollback")
async def rollback_action(
    action_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("rollback")),
) -> dict:
    action = db.get(SimulatedAction, action_id)
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulated action not found")
    try:
        updated = await rollback_simulated_action(db, action, actor.user_id, actor.role)
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _serialize(updated)
