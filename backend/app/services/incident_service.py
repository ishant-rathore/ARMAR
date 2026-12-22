"""Incident pipeline: run the LangGraph workflow, persist results, redact secrets,
record append-only audit trail, enforce optimistic case_version approval gates,
and manage mock containment actions with TTL expiry & rollback (SIMULATION ONLY).
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents.common import trace_entry, utc_now_iso
from ..agents.graph import get_graph
from ..config import get_settings
from ..database import SessionLocal
from ..models import Incident, RealControl, SimulatedAction, utc_now
from ..redaction import normalize_event
from ..schemas import SecurityEvent
from ..ws_manager import manager
from .audit_service import record_audit
from .defense_sync import sync_controls_to_lab
from .gemini_analysis import ai_trace_summary, analyze_incident

# Incidents in these states can still take new live decoy events.
OPEN_STATUSES = ("analyzed", "pending_approval")


class ApprovalError(Exception):
    """Raised when an incident cannot be approved/rejected (stale, duplicate, or invalid state)."""


def event_to_dict(event: SecurityEvent, source_mode: str = "replay") -> dict:
    data = event.model_dump()
    data["timestamp"] = event.timestamp.isoformat()
    return normalize_event(data, source_mode=source_mode)


def _dedupe_events(existing: list[dict], incoming: list[dict]) -> tuple[list[dict], int]:
    """Deduplicate events by deterministic event_id while preserving chronological order."""
    seen = {str(e.get("event_id")) for e in existing if e.get("event_id")}
    merged = list(existing)
    added = 0
    for event in incoming:
        ev_id = str(event.get("event_id") or "")
        if ev_id and ev_id in seen:
            continue
        if ev_id:
            seen.add(ev_id)
        merged.append(event)
        added += 1
    return merged, added


def _run_graph(incident_id: str, title: str, source: str, events: list[dict]) -> dict:
    state = {
        "incident_id": incident_id,
        "title": title,
        "source": source,
        "raw_events": events,
        "trace": [],
        "errors": [],
    }
    return get_graph().invoke(state)


def _auto_enforce(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Auto-apply low-impact recommended actions on the protected website (live events only)."""
    if incident.source_mode == "replay":
        return []
    settings = get_settings()
    response = dict(incident.response or {})
    enforced: list[dict[str, Any]] = []
    new_count = 0
    now_dt = utc_now()
    ttl = settings.default_action_ttl_seconds
    for rec in list(response.get("recommended_actions") or []):
        action_type = str(rec.get("action") or "")
        target = str(rec.get("target") or "")
        if action_type != "rate_limit_source_ip" or rec.get("requires_approval") or not target:
            continue
        exists = db.scalar(
            select(RealControl).where(
                RealControl.incident_id == incident.id,
                RealControl.action_type == action_type,
                RealControl.target == target,
            )
        )
        if exists is not None:
            if exists.status == "active":
                enforced.append(
                    {
                        "control_id": exists.control_id,
                        "action_type": exists.action_type,
                        "target": exists.target,
                        "status": exists.status,
                        "applied_by": exists.applied_by,
                        "auto": True,
                        "enforcement_layer": "website_application",
                        "expires_at": exists.expires_at.isoformat() if exists.expires_at else None,
                    }
                )
            continue
        control = RealControl(
            control_id=f"ctl_{uuid.uuid4().hex[:14]}",
            incident_id=incident.id,
            action_type=action_type,
            target=target,
            site_url=settings.test_lab_url,
            status="active",
            applied_by="ARMAR Defense Agent (auto)",
            reason=str(rec.get("reason") or "Automatic low-impact protection"),
            applied_at=now_dt,
            expires_at=now_dt + timedelta(seconds=ttl),
        )
        db.add(control)
        new_count += 1
        enforced.append(
            {
                "control_id": control.control_id,
                "action_type": action_type,
                "target": target,
                "status": "active",
                "applied_by": control.applied_by,
                "auto": True,
                "enforcement_layer": "website_application",
                "expires_at": control.expires_at.isoformat(),
            }
        )
    if enforced:
        response["auto_enforced_actions"] = enforced
        incident.response = response
        db.add(incident)
    if new_count:
        record_audit(
            db,
            actor_id="defense-agent",
            actor_role="agent",
            event_type="auto_enforcement_applied",
            incident_id=incident.id,
            outcome="active",
            details={"actions": [{"action": e["action_type"], "target": e["target"]} for e in enforced if e.get("auto")]},
        )
    if enforced or new_count:
        db.commit()
        db.refresh(incident)
    return enforced


def _sync_live_enforcement(db: Session, incident: Incident) -> dict[str, Any] | None:
    sync_result = sync_controls_to_lab(db)
    resp = dict(incident.response or {})
    resp["enforcement_sync"] = sync_result
    incident.response = resp
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return sync_result


def _apply_result(incident: Incident, result: dict) -> None:
    risk = result.get("risk", {})
    response = result.get("response", {})
    incident.status = result.get("status", "analyzed")
    incident.risk_score = risk.get("score")
    incident.risk_severity = risk.get("severity")
    incident.requires_approval = bool(response.get("requires_approval", False))
    incident.approval_status = result.get("approval_status", "not_required")
    incident.raw_events = result.get("raw_events", [])
    incident.detections = result.get("detections", {})
    incident.deception = result.get("deception", {})
    incident.investigation = result.get("investigation", {})
    incident.intelligence = result.get("intelligence", {})
    incident.risk = risk
    incident.response = response
    incident.report = result.get("report", {})
    incident.trace = result.get("trace", [])
    incident.errors = result.get("errors", [])


async def _attach_ai_analysis(db: Session, incident: Incident) -> None:
    """Add schema-validated Gemini analysis (or an explicit unavailable status)."""
    analysis = await analyze_incident(db, incident)
    _apply_ai_analysis(incident, analysis)


def _apply_ai_analysis(incident: Incident, analysis: dict[str, Any]) -> None:
    """Merge Gemini output into the incident sections. Never touches deterministic risk/actions."""
    if analysis.get("status") == "completed":
        # Distribute Gemini reasoning into each agent's result section so every
        # agent role is visibly Gemini-assisted when a key is configured.
        out = analysis.get("output") or {}
        model = analysis.get("model")
        det = dict(incident.detections or {})
        det["gemini"] = {
            "status": "completed",
            "model": model,
            "triage": out.get("attack_classification"),
            "confidence": out.get("confidence"),
        }
        incident.detections = det
        dec = dict(incident.deception or {})
        dec["gemini_notes"] = out.get("deception_notes")
        incident.deception = dec
        intel = dict(incident.intelligence or {})
        intel["gemini_assessment"] = {
            "status": "completed",
            "model": model,
            "risk_assessment": out.get("risk_assessment"),
        }
        incident.intelligence = intel
        resp = dict(incident.response or {})
        resp["ai_recommendations"] = out.get("defensive_recommendations") or []
        incident.response = resp
        report = dict(incident.report or {})
        report["ai_analysis"] = analysis
        report["ai_status"] = analysis.get("status", "unavailable")
        report["ai_summary"] = out.get("incident_report_summary")
        incident.report = report
    else:
        report = dict(incident.report or {})
        report["ai_analysis"] = analysis
        report["ai_status"] = analysis.get("status", "unavailable")
        incident.report = report
    investigation = dict(incident.investigation or {})
    investigation["ai_analysis"] = analysis
    if analysis.get("status") == "completed":
        out = analysis.get("output") or {}
        investigation["gemini_reasoning"] = {
            "status": "completed",
            "model": analysis.get("model"),
            "timeline_explanation": out.get("timeline_explanation"),
            "mitre_techniques": out.get("mitre_techniques"),
            "confidence": out.get("confidence"),
        }
    incident.investigation = investigation
    incident.trace = list(incident.trace or []) + [
        trace_entry(
            "Gemini AI Reasoning",
            "ai_analysis",
            ai_trace_summary(analysis),
            status=str(analysis.get("status", "unavailable")),
            duration_ms=analysis.get("duration_ms"),
            started_at=analysis.get("started_at"),
        )
    ]


# Background Gemini analysis for live events: ingest must stay fast and atomic so
# concurrent events from one attacker correlate into one incident. Gemini runs
# after the deterministic result is committed, coalesced per incident.
_AI_RUNNING: set[tuple[int, str]] = set()
_AI_DIRTY: set[tuple[int, str]] = set()
_AI_TASKS: set[asyncio.Task] = set()


def _schedule_ai_analysis(incident_id: str) -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = loop.create_task(_attach_ai_analysis_bg(incident_id))
    _AI_TASKS.add(task)
    task.add_done_callback(_AI_TASKS.discard)


async def _run_ai_once(incident_id: str) -> None:
    db = SessionLocal()
    try:
        incident = db.get(Incident, incident_id)
        if incident is None:
            return
        # Gemini reads the current incident, then we re-fetch the latest row
        # before saving so concurrent event updates are never overwritten.
        analysis = await analyze_incident(db, incident)
        db.expire_all()
        fresh = db.get(Incident, incident_id)
        if fresh is None:
            return
        _apply_ai_analysis(fresh, analysis)
        db.add(fresh)
        db.commit()
        db.refresh(fresh)
        await manager.broadcast(
            {
                "type": "incident_updated",
                "incident_id": fresh.id,
                "status": fresh.status,
                "risk_score": fresh.risk_score,
                "risk_severity": fresh.risk_severity,
                "case_version": fresh.case_version,
                "ai_status": (fresh.report or {}).get("ai_status"),
            }
        )
    except Exception:  # noqa: BLE001 - background AI must never break ingestion
        db.rollback()
    finally:
        db.close()


async def _attach_ai_analysis_bg(incident_id: str) -> None:
    key = (id(asyncio.get_running_loop()), incident_id)
    if key in _AI_RUNNING:
        _AI_DIRTY.add(key)
        return
    _AI_RUNNING.add(key)
    try:
        while True:
            _AI_DIRTY.discard(key)
            await _run_ai_once(incident_id)
            if key not in _AI_DIRTY:
                break
    finally:
        _AI_RUNNING.discard(key)
        _AI_DIRTY.discard(key)


async def run_incident_pipeline(
    db: Session,
    title: str,
    events: list[SecurityEvent],
    source: str = "api",
    source_mode: str = "replay",
    actor_id: str = "system",
    actor_role: str = "system",
) -> Incident:
    """Run all five agents on sanitized, deduplicated events and store a new incident."""
    incident_id = str(uuid.uuid4())
    normalized_raw = [event_to_dict(event, source_mode=source_mode) for event in events]
    deduped, _ = _dedupe_events([], normalized_raw)

    incident = Incident(
        id=incident_id,
        title=title,
        source=source,
        source_mode=source_mode,
        case_version=1,
        status="running",
    )

    result = _run_graph(incident_id, title, source, deduped)
    _apply_result(incident, result)
    await _attach_ai_analysis(db, incident)

    db.add(incident)
    record_audit(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        event_type="incident_created",
        incident_id=incident_id,
        outcome=incident.status,
        details={
            "source": source,
            "source_mode": source_mode,
            "event_count": len(deduped),
            "risk_score": incident.risk_score,
            "risk_severity": incident.risk_severity,
            "policy_version": (incident.risk or {}).get("policy_version", "v0.1"),
        },
    )
    db.commit()
    db.refresh(incident)
    enforced = _auto_enforce(db, incident)
    enforcement_sync = _sync_live_enforcement(db, incident) if enforced else None

    await manager.broadcast(
        {
            "type": "incident_created",
            "incident_id": incident.id,
            "title": incident.title,
            "status": incident.status,
            "source_mode": incident.source_mode,
            "risk_score": incident.risk_score,
            "risk_severity": incident.risk_severity,
            "auto_enforced": enforced,
            "enforcement_sync": enforcement_sync,
        }
    )
    return incident


def _find_open_incident(db: Session, source_ip: str | None, window_minutes: int) -> Incident | None:
    """Find a recent open decoy incident that already holds events from this source IP."""
    if not source_ip:
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    recent = db.scalars(
        select(Incident)
        .where(Incident.source == "decoy")
        .where(Incident.status.in_(OPEN_STATUSES))
        .order_by(Incident.created_at.desc())
        .limit(20)
    ).all()
    for incident in recent:
        created = incident.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created is not None and created < cutoff:
            continue
        if any(event.get("source_ip") == source_ip for event in (incident.raw_events or [])):
            return incident
    return None


async def ingest_decoy_event(db: Session, event: SecurityEvent, source_mode: str = "live_lab") -> Incident:
    """Add one sanitized decoy event to an open incident for the same source IP, or start a new one."""
    settings = get_settings()
    normalized = event_to_dict(event, source_mode=source_mode)
    existing = _find_open_incident(db, event.source_ip, settings.decoy_event_window_minutes)

    if existing is not None:
        merged, added = _dedupe_events(list(existing.raw_events or []), [normalized])
        if added == 0:
            record_audit(
                db,
                actor_id="decoy-service",
                actor_role="sensor",
                event_type="event_deduplicated",
                incident_id=existing.id,
                outcome="skipped_duplicate",
                details={"event_id": normalized.get("event_id")},
                commit=True,
            )
            return existing

        result = _run_graph(existing.id, existing.title, existing.source, merged)
        _apply_result(existing, result)
        existing.case_version = int(existing.case_version or 1) + 1
        db.add(existing)
        record_audit(
            db,
            actor_id="decoy-service",
            actor_role="sensor",
            event_type="incident_updated_by_sensor",
            incident_id=existing.id,
            outcome=existing.status,
            details={
                "event_id": normalized.get("event_id"),
                "case_version": existing.case_version,
                "risk_score": existing.risk_score,
            },
        )
        db.commit()
        db.refresh(existing)
        enforced = _auto_enforce(db, existing)
        enforcement_sync = _sync_live_enforcement(db, existing) if enforced else None
        _schedule_ai_analysis(existing.id)

        await manager.broadcast(
            {
                "type": "incident_updated",
                "incident_id": existing.id,
                "status": existing.status,
                "risk_score": existing.risk_score,
                "risk_severity": existing.risk_severity,
                "case_version": existing.case_version,
                "auto_enforced": enforced,
                "enforcement_sync": enforcement_sync,
            }
        )
        return existing

    incident_id = str(uuid.uuid4())
    title = f"Live decoy activity: {event.source_ip or 'unknown source'}"
    incident = Incident(
        id=incident_id,
        title=title,
        source="decoy",
        source_mode=source_mode,
        case_version=1,
        status="running",
    )

    result = _run_graph(incident_id, title, "decoy", [normalized])
    _apply_result(incident, result)

    db.add(incident)
    record_audit(
        db,
        actor_id="decoy-service",
        actor_role="sensor",
        event_type="live_decoy_incident_created",
        incident_id=incident_id,
        outcome=incident.status,
        details={
            "event_id": normalized.get("event_id"),
            "source_ip": event.source_ip,
            "asset": event.asset,
            "risk_score": incident.risk_score,
        },
    )
    db.commit()
    db.refresh(incident)
    enforced = _auto_enforce(db, incident)
    enforcement_sync = _sync_live_enforcement(db, incident) if enforced else None
    _schedule_ai_analysis(incident.id)

    await manager.broadcast(
        {
            "type": "incident_created",
            "incident_id": incident.id,
            "title": incident.title,
            "status": incident.status,
            "source_mode": incident.source_mode,
            "risk_score": incident.risk_score,
            "risk_severity": incident.risk_severity,
            "auto_enforced": enforced,
            "enforcement_sync": enforcement_sync,
        }
    )
    return incident


def refresh_action_expiries(db: Session, actions: list[SimulatedAction]) -> list[SimulatedAction]:
    """Mark any active simulated containment action whose TTL elapsed as expired."""
    now = utc_now()
    changed = False
    for action in actions:
        expires = action.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if action.status == "simulated_applied" and expires is not None and now >= expires:
            action.status = "expired"
            db.add(action)
            record_audit(
                db,
                actor_id="policy-timer",
                actor_role="system",
                event_type="simulated_action_expired",
                incident_id=action.incident_id,
                outcome="expired",
                details={"action_id": action.action_id, "target": action.target},
            )
            changed = True
    if changed:
        db.commit()
    return actions


async def decide_approval(
    db: Session,
    incident: Incident,
    decision: str,
    note: str | None = None,
    *,
    actor_id: str = "analyst (no authentication in skeleton)",
    actor_role: str = "approver",
    expected_case_version: int | None = None,
    ttl_seconds: int | None = None,
) -> Incident:
    """Record a human decision bound to case_version.

    On approval, applies MOCK containment records only (simulation_only=True,
    with TTL expiry and rollback support). NEVER mutates host firewall or OS state.
    """
    if incident.approval_status != "pending":
        raise ApprovalError("Incident is not waiting for approval.")

    current_version = int(incident.case_version or 1)
    if expected_case_version is not None and expected_case_version != current_version:
        raise ApprovalError(
            f"Stale case version: expected v{expected_case_version}, current is v{current_version}. Refresh before deciding."
        )

    settings = get_settings()
    ttl = ttl_seconds or settings.default_action_ttl_seconds
    approved = decision == "approve"
    now_dt = utc_now()
    now = utc_now_iso()
    executed_mock: list[dict[str, Any]] = []
    enforced_real: list[dict[str, Any]] = []

    incident.approval_status = "approved" if approved else "rejected"
    incident.status = "approved" if approved else "dismissed"
    if not approved and note:
        incident.dismiss_reason = note

    response = dict(incident.response or {})
    if approved:
        recommended = list(response.get("recommended_actions") or [])
        for rec in recommended:
            if not rec.get("requires_approval"):
                continue
            action_type = str(rec.get("action") or "monitor")
            target = str(rec.get("target") or "unknown")
            # Idempotency check: never create duplicate simulated actions for the same incident+action+target
            exists = db.scalar(
                select(SimulatedAction).where(
                    SimulatedAction.incident_id == incident.id,
                    SimulatedAction.action_type == action_type,
                    SimulatedAction.target == target,
                )
            )
            if exists is not None:
                continue
            sim_action = SimulatedAction(
                action_id=f"sim_{uuid.uuid4().hex[:14]}",
                incident_id=incident.id,
                case_version=current_version,
                action_type=action_type,
                target=target,
                ttl_seconds=ttl,
                status="simulated_applied",
                simulation_only=True,
                approved_by=actor_id,
                rationale=note or str(rec.get("reason") or ""),
                applied_at=now_dt,
                expires_at=now_dt + timedelta(seconds=ttl),
            )
            db.add(sim_action)
            executed_mock.append(
                {
                    "action_id": sim_action.action_id,
                    "action_type": sim_action.action_type,
                    "target": sim_action.target,
                    "ttl_seconds": sim_action.ttl_seconds,
                    "expires_at": sim_action.expires_at.isoformat(),
                    "simulation_only": True,
                    "status": "simulated_applied",
                }
            )
            # Real application-level control on the protected website for live incidents.
            if incident.source_mode != "replay" and action_type in (
                "block_source_ip",
                "rate_limit_source_ip",
                "terminate_session",
            ):
                existing_real = db.scalar(
                    select(RealControl).where(
                        RealControl.incident_id == incident.id,
                        RealControl.action_type == action_type,
                        RealControl.target == target,
                    )
                )
                if existing_real is None:
                    real_control = RealControl(
                        control_id=f"ctl_{uuid.uuid4().hex[:14]}",
                        incident_id=incident.id,
                        action_type=action_type,
                        target=target,
                        site_url=settings.test_lab_url,
                        status="active",
                        applied_by=actor_id,
                        reason=note or str(rec.get("reason") or "Approved by human"),
                        applied_at=now_dt,
                        expires_at=now_dt + timedelta(seconds=ttl),
                    )
                    db.add(real_control)
                    enforced_real.append(
                        {
                            "control_id": real_control.control_id,
                            "action_type": action_type,
                            "target": target,
                            "status": "active",
                            "applied_by": actor_id,
                            "enforcement_layer": "website_application",
                            "expires_at": real_control.expires_at.isoformat(),
                        }
                    )

    response["approval"] = {
        "decision": incident.approval_status,
        "decided_at": now,
        "decided_by": actor_id,
        "decided_role": actor_role,
        "case_version": current_version,
        "note": note,
        "executed_actions": [],
        "simulated_actions": executed_mock,
        "real_enforced_actions": enforced_real,
        "note_execution": (
            f"{len(executed_mock)} action(s) approved by human; {len(enforced_real)} real application-level control(s) enforced on the protected website (403 block / 429 rate limit / 401 session revoke, TTL {ttl}s). Containment ledger remains SIMULATION ONLY; no host firewall mutation."
            if approved and executed_mock
            else "Decision recorded only. No host action was executed."
        ),
    }
    if executed_mock:
        response["simulated_actions"] = executed_mock
    if enforced_real:
        response["real_enforced_actions"] = enforced_real
    incident.response = response

    if approved:
        summary = (
            f"{actor_id} ({actor_role}) approved recommended actions on v{current_version}. "
            f"{len(executed_mock)} containment record(s) logged (TTL {ttl}s); "
            f"{len(enforced_real)} real control(s) enforced on the protected website application layer. No host firewall change."
        )
    else:
        summary = f"{actor_id} ({actor_role}) rejected/dismissed recommended actions on v{current_version}."
    incident.trace = list(incident.trace or []) + [
        trace_entry("Orchestrator", "approval_decision", summary)
    ]

    db.add(incident)
    record_audit(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        event_type="approval_decision",
        incident_id=incident.id,
        outcome=incident.approval_status,
        details={
            "decision": decision,
            "case_version": current_version,
            "ttl_seconds": ttl if approved else None,
            "simulated_action_count": len(executed_mock),
            "note": note,
        },
    )
    db.commit()
    db.refresh(incident)

    # Sync approved controls to the isolated test lab (localhost:3001) when applied.
    lab_sync = None
    if approved and (executed_mock or enforced_real):
        lab_sync = sync_controls_to_lab(db)
        resp_copy = dict(incident.response or {})
        resp_copy["lab_enforcement_sync"] = lab_sync
        resp_copy["enforcement_sync"] = lab_sync
        incident.response = resp_copy
        db.add(incident)
        db.commit()
        db.refresh(incident)

    await manager.broadcast(
        {
            "type": "incident_updated",
            "incident_id": incident.id,
            "status": incident.status,
            "approval_status": incident.approval_status,
            "simulated_actions": executed_mock,
            "lab_enforcement_sync": lab_sync,
        }
    )
    return incident


def add_incident_note(
    db: Session,
    incident: Incident,
    note: str,
    category: str,
    actor_id: str,
    actor_role: str,
) -> Incident:
    entry = {
        "note_id": f"note_{uuid.uuid4().hex[:10]}",
        "timestamp": utc_now_iso(),
        "actor_id": actor_id,
        "actor_role": actor_role,
        "category": category,
        "note": note,
    }
    incident.notes = list(incident.notes or []) + [entry]
    if category == "dismissal":
        incident.dismiss_reason = note
    db.add(incident)
    record_audit(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        event_type=f"incident_{category}",
        incident_id=incident.id,
        outcome="recorded",
        details={"note_id": entry["note_id"], "category": category, "note": note},
    )
    db.commit()
    db.refresh(incident)
    return incident


async def rollback_simulated_action(
    db: Session,
    action: SimulatedAction,
    actor_id: str,
    actor_role: str,
) -> SimulatedAction:
    if action.status != "simulated_applied":
        raise ApprovalError(f"Action {action.action_id} cannot be rolled back (status: {action.status}).")
    action.status = "rolled_back"
    action.rolled_back_at = utc_now()
    action.rolled_back_by = actor_id
    db.add(action)
    # Roll back the matching real application-level control on the protected website.
    real_rows = db.scalars(
        select(RealControl).where(
            RealControl.incident_id == action.incident_id,
            RealControl.action_type == action.action_type,
            RealControl.target == action.target,
            RealControl.status == "active",
        )
    ).all()
    for rc in real_rows:
        rc.status = "rolled_back"
        rc.rolled_back_at = utc_now()
        rc.rolled_back_by = actor_id
        db.add(rc)
        record_audit(
            db,
            actor_id=actor_id,
            actor_role=actor_role,
            event_type="real_control_rolled_back",
            incident_id=action.incident_id,
            outcome="rolled_back",
            details={"control_id": rc.control_id, "target": rc.target, "action_type": rc.action_type},
        )
    record_audit(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        event_type="simulated_action_rollback",
        incident_id=action.incident_id,
        outcome="rolled_back",
        details={"action_id": action.action_id, "target": action.target, "action_type": action.action_type},
    )
    db.commit()
    db.refresh(action)
    sync_controls_to_lab(db)
    await manager.broadcast(
        {
            "type": "action_rolled_back",
            "action_id": action.action_id,
            "incident_id": action.incident_id,
            "status": action.status,
        }
    )
    return action
