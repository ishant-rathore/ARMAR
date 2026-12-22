"""Controlled learning & feedback mechanism (Module H).

Stores analyst FP/FN/TP feedback and versioned detection threshold proposals.
Explicitly rule-based adaptation & historical retrieval — NOT LLM self-training.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import Actor, require_permission
from ..database import get_db
from ..models import FeedbackEntry, Incident, RuleProposal
from ..services.audit_service import record_audit

router = APIRouter(prefix="/learning", tags=["learning"])


class FeedbackCreate(BaseModel):
    incident_id: str = Field(min_length=4, max_length=64)
    label: Literal["true_positive", "false_positive", "false_negative"]
    note: str = Field(default="", max_length=400)


class RuleProposalCreate(BaseModel):
    version: str = Field(min_length=2, max_length=20)
    description: str = Field(min_length=4, max_length=400)
    auth_failure_threshold: int = Field(ge=1, le=20)
    approval_threshold: int = Field(ge=30, le=100)


@router.get("/feedback")
def list_feedback(db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(FeedbackEntry).order_by(FeedbackEntry.created_at.desc()).limit(100)).all()
    return {
        "adaptation_type": "rule_based_adaptation_and_retrieval",
        "llm_self_training": False,
        "summary": {
            "total": len(rows),
            "true_positive": sum(1 for r in rows if r.label == "true_positive"),
            "false_positive": sum(1 for r in rows if r.label == "false_positive"),
            "false_negative": sum(1 for r in rows if r.label == "false_negative"),
        },
        "entries": [
            {
                "feedback_id": r.feedback_id,
                "incident_id": r.incident_id,
                "label": r.label,
                "note": r.note,
                "actor_id": r.actor_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.post("/feedback")
def submit_feedback(
    payload: FeedbackCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("annotate")),
) -> dict:
    inc = db.get(Incident, payload.incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    entry = FeedbackEntry(
        feedback_id=f"fb_{uuid.uuid4().hex[:12]}",
        incident_id=payload.incident_id,
        label=payload.label,
        note=payload.note,
        actor_id=actor.user_id,
    )
    db.add(entry)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="analyst_feedback_recorded",
        incident_id=payload.incident_id,
        outcome=payload.label,
        details={"feedback_id": entry.feedback_id, "label": payload.label},
    )
    db.commit()
    return {"ok": True, "feedback_id": entry.feedback_id, "label": entry.label}


@router.get("/rules")
def list_rule_proposals(db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(RuleProposal).order_by(RuleProposal.created_at.desc()).limit(50)).all()
    return {
        "proposals": [
            {
                "proposal_id": r.proposal_id,
                "version": r.version,
                "description": r.description,
                "auth_failure_threshold": r.auth_failure_threshold,
                "approval_threshold": r.approval_threshold,
                "status": r.status,
                "proposed_by": r.proposed_by,
                "approved_by": r.approved_by,
                "eval_summary": r.eval_summary,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "approved_at": r.approved_at.isoformat() if r.approved_at else None,
            }
            for r in rows
        ]
    }


@router.post("/rules/propose")
def propose_rule(
    payload: RuleProposalCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("investigate")),
) -> dict:
    # Evaluate proposed approval_threshold against stored historical incidents.
    incidents = db.scalars(select(Incident)).all()
    would_gate = sum(1 for i in incidents if (i.risk_score or 0) >= payload.approval_threshold)
    eval_summary = (
        f"Evaluated against {len(incidents)} historical incident(s): "
        f"{would_gate} would require human approval at threshold >= {payload.approval_threshold}."
    )
    prop = RuleProposal(
        proposal_id=f"rp_{uuid.uuid4().hex[:12]}",
        version=payload.version,
        description=payload.description,
        auth_failure_threshold=payload.auth_failure_threshold,
        approval_threshold=payload.approval_threshold,
        status="pending",
        proposed_by=actor.user_id,
        eval_summary=eval_summary,
    )
    db.add(prop)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="rule_proposal_created",
        outcome="pending",
        details={"proposal_id": prop.proposal_id, "version": prop.version},
    )
    db.commit()
    return {"ok": True, "proposal_id": prop.proposal_id, "eval_summary": eval_summary}


@router.post("/rules/{proposal_id}/approve")
def approve_rule(
    proposal_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("admin")),
) -> dict:
    prop = db.get(RuleProposal, proposal_id)
    if prop is None:
        raise HTTPException(status_code=404, detail="Rule proposal not found")
    prop.status = "approved"
    prop.approved_by = actor.user_id
    prop.approved_at = datetime.now(timezone.utc)
    db.add(prop)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="rule_proposal_approved",
        outcome="approved",
        details={"proposal_id": prop.proposal_id, "version": prop.version},
    )
    db.commit()
    return {"ok": True, "proposal_id": prop.proposal_id, "status": "approved", "approved_by": actor.user_id}
