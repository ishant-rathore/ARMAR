"""Append-only audit logging service (FR-017, AUD-01)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditLog, utc_now
from ..redaction import sanitize_payload


def record_audit(
    db: Session,
    *,
    actor_id: str,
    actor_role: str,
    event_type: str,
    outcome: str,
    incident_id: str | None = None,
    correlation_id: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append an immutable audit entry. Sensitive keys in details are redacted."""
    entry = AuditLog(
        audit_id=f"aud_{uuid.uuid4().hex[:16]}",
        timestamp=utc_now(),
        actor_id=actor_id,
        actor_role=actor_role,
        event_type=event_type,
        incident_id=incident_id,
        correlation_id=correlation_id or (incident_id or f"cor_{uuid.uuid4().hex[:12]}"),
        outcome=outcome,
        details=sanitize_payload(details or {}),
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry


def list_audit(
    db: Session,
    *,
    incident_id: str | None = None,
    actor_id: str | None = None,
    event_type: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    stmt = select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)
    if incident_id:
        stmt = stmt.where(AuditLog.incident_id == incident_id)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
    rows = db.scalars(stmt).all()
    return [
        {
            "audit_id": row.audit_id,
            "timestamp": row.timestamp.isoformat() if row.timestamp else None,
            "actor_id": row.actor_id,
            "actor_role": row.actor_role,
            "event_type": row.event_type,
            "incident_id": row.incident_id,
            "correlation_id": row.correlation_id,
            "outcome": row.outcome,
            "details": row.details or {},
        }
        for row in rows
    ]
