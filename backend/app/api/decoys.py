"""Decoy trap routes: heartbeat registration and live trap health."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..schemas import DecoyHeartbeat
from ..services.decoy_service import list_traps, register_heartbeat
from .events import require_decoy_key

router = APIRouter(prefix="/decoys", tags=["decoys"])


@router.post("/heartbeat", dependencies=[Depends(require_decoy_key)])
def heartbeat(payload: DecoyHeartbeat, db: Session = Depends(get_db)) -> dict:
    """Decoy service reports that its traps are armed."""
    register_heartbeat(db, [trap.model_dump() for trap in payload.traps])
    return {"ok": True, "registered": [trap.asset for trap in payload.traps]}


@router.get("")
def get_traps(db: Session = Depends(get_db)) -> dict:
    """List traps with status, engagement counts and a per-minute activity series."""
    return {"traps": list_traps(db)}
