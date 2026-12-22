"""Metrics, event explorer, read-only policy, and admin demo reset endpoints."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..auth import Actor, require_permission
from ..config import get_settings
from ..database import get_db
from ..models import Incident, QuarantinedEvent, SimulatedAction
from ..risk.scoring import DEFAULT_RISK_CONFIG, POLICY_VERSION
from ..services.audit_service import record_audit

router = APIRouter(tags=["metrics"])

DECOY_EVENT_TYPES = {
    "decoy_login_attempt",
    "decoy_login_success",
    "decoy_data_access",
    "decoy_portal_view",
    "decoy_ssh_connect",
}


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@router.get("/events")
def list_events(
    q: str | None = Query(default=None, max_length=120),
    event_type: str | None = Query(default=None),
    source: str | None = Query(default=None),
    asset: str | None = Query(default=None),
    decoy_only: bool = Query(default=False),
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    """Flattened, searchable, filterable event feed across all stored incidents."""
    incidents = db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(50)).all()
    items: list[dict] = []
    query_lower = q.lower() if q else None
    for inc in incidents:
        for ev in inc.raw_events or []:
            etype = str(ev.get("event_type") or "")
            is_decoy = (
                etype in DECOY_EVENT_TYPES
                or bool((ev.get("detail") or {}).get("is_decoy"))
                or str(ev.get("asset") or "").startswith("decoy-")
            )
            if decoy_only and not is_decoy:
                continue
            if event_type and etype != event_type:
                continue
            if source and ev.get("source") != source:
                continue
            if asset and ev.get("asset") != asset:
                continue
            if query_lower:
                blob = f"{etype} {ev.get('source_ip') or ''} {ev.get('asset') or ''} {ev.get('user') or ''} {ev.get('event_id') or ''}".lower()
                if query_lower not in blob:
                    continue
            items.append(
                {
                    **ev,
                    "incident_id": inc.id,
                    "incident_title": inc.title,
                    "incident_severity": inc.risk_severity,
                    "is_decoy": is_decoy,
                    "source_mode": ev.get("source_mode") or inc.source_mode or "replay",
                }
            )
    items.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
    return {"events": items[:limit], "total": len(items)}


@router.get("/metrics/timeseries")
def get_metrics_timeseries(db: Session = Depends(get_db)) -> dict:
    """Bucket actual stored events into Honeypot Diversions vs Non-Decoy Load."""
    incidents = db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(50)).all()
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"decoy": 0, "production": 0})
    total_decoy = 0
    total_prod = 0

    for inc in incidents:
        for ev in inc.raw_events or []:
            dt = _parse_iso(str(ev.get("timestamp") or ""))
            label = dt.strftime("%H:%M") if dt else "unknown"
            is_decoy = (
                str(ev.get("event_type") or "") in DECOY_EVENT_TYPES
                or bool((ev.get("detail") or {}).get("is_decoy"))
                or str(ev.get("asset") or "").startswith("decoy-")
            )
            if is_decoy:
                buckets[label]["decoy"] += 1
                total_decoy += 1
            else:
                buckets[label]["production"] += 1
                total_prod += 1

    series = [
        {"bucket": key, "decoy_diversions": vals["decoy"], "production_load": vals["production"]}
        for key, vals in sorted(buckets.items())
    ]
    total_all = total_decoy + total_prod
    deception_ratio = round((total_decoy / total_all) * 100) if total_all > 0 else 0
    return {
        "series": series[-12:],
        "totals": {
            "decoy_events": total_decoy,
            "production_events": total_prod,
            "total_events": total_all,
            "deception_ratio_pct": deception_ratio,
        },
        "measured_note": "Computed strictly from stored incidents/events.",
    }


@router.get("/policy")
def get_policy() -> dict:
    """Read-only scoring & governance policy metadata."""
    settings = get_settings()
    return {
        "policy_version": POLICY_VERSION,
        "approval_threshold": settings.approval_threshold,
        "default_action_ttl_seconds": settings.default_action_ttl_seconds,
        "default_source_mode": settings.default_source_mode,
        "simulation_only": True,
        "weights": DEFAULT_RISK_CONFIG.weights,
        "caps": DEFAULT_RISK_CONFIG.caps,
        "severity_bands": {"Low": "0-29", "Medium": "30-59", "High": "60-79", "Critical": "80-100"},
        "allowlisted_actions": [
            "monitor",
            "alert",
            "rate_limit_source_ip",
            "block_source_ip",
            "terminate_session",
        ],
    }


@router.post("/admin/reset")
def reset_demo_state(
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("reset")),
) -> dict:
    """Clear incidents, simulated actions, and quarantine rows. Audit log is PRESERVED (append-only)."""
    inc_deleted = db.execute(delete(Incident)).rowcount or 0
    act_deleted = db.execute(delete(SimulatedAction)).rowcount or 0
    q_deleted = db.execute(delete(QuarantinedEvent)).rowcount or 0
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="admin_demo_reset",
        outcome="completed",
        details={
            "incidents_deleted": inc_deleted,
            "actions_deleted": act_deleted,
            "quarantined_deleted": q_deleted,
        },
    )
    db.commit()
    return {
        "ok": True,
        "incidents_deleted": inc_deleted,
        "actions_deleted": act_deleted,
        "quarantined_deleted": q_deleted,
        "audit_preserved": True,
    }
