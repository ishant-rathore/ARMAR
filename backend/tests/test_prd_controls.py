"""Tests for ARMAR PRD controls: RBAC, redaction, dedup, mock TTL actions, audit, reports, benign control."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth import authenticate_demo_user, verify_token
from app.database import Base, get_db
from app.main import app
from app.models import AuditLog, SimulatedAction
from app.redaction import normalize_event, sanitize_payload
from app.schemas import SecurityEvent
from app.services.assistant_service import answer_question
from app.services.incident_service import (
    ApprovalError,
    decide_approval,
    refresh_action_expiries,
    rollback_simulated_action,
    run_incident_pipeline,
)
from app.services.report_service import render_markdown_report
from app.simulated_events import BENIGN_CONTROL_EVENTS, SIMULATED_EVENTS


def _session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_secret_redaction_strips_sensitive_keys():
    dirty = {
        "password": "super-secret-password",
        "nested": {"api_key": "sk-12345678901234567890", "safe": "ok"},
        "note": "normal log text",
    }
    cleaned = sanitize_payload(dirty)
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == "ok"
    assert cleaned["note"] == "normal log text"


def test_normalize_event_assigns_deterministic_id():
    raw = dict(SIMULATED_EVENTS[0])
    e1 = normalize_event(raw, source_mode="replay")
    e2 = normalize_event(raw, source_mode="replay")
    assert e1["event_id"] == e2["event_id"]
    assert e1["event_id"].startswith("evt_")
    assert e1["source_mode"] == "replay"


def test_demo_rbac_token_and_expiry():
    result = authenticate_demo_user("approver", "armar-approver")
    assert result is not None
    token, actor, _ = result
    assert actor.role == "approver"
    assert "approve" in actor.permissions
    verified = verify_token(token)
    assert verified.user_id == "approver"
    assert authenticate_demo_user("approver", "wrong") is None
    with pytest.raises(HTTPException):
        verify_token("bad.token")


def test_approval_stale_version_fails_closed_and_creates_mock_action():
    db = _session()
    events = [SecurityEvent.model_validate(item) for item in SIMULATED_EVENTS]
    inc = asyncio.run(run_incident_pipeline(db, "Test attack", events, source="simulated", source_mode="replay"))
    assert inc.case_version == 1
    assert inc.approval_status == "pending"

    with pytest.raises(ApprovalError, match="Stale case version"):
        asyncio.run(
            decide_approval(
                db, inc, "approve", "bad version",
                actor_id="approver", actor_role="approver", expected_case_version=99,
            )
        )

    approved = asyncio.run(
        decide_approval(
            db, inc, "approve", "verified in lab",
            actor_id="approver", actor_role="approver", expected_case_version=1, ttl_seconds=600,
        )
    )
    assert approved.status == "approved"
    actions = db.query(SimulatedAction).filter_by(incident_id=inc.id).all()
    assert len(actions) >= 1
    assert all(a.simulation_only is True for a in actions)
    assert all(a.status == "simulated_applied" for a in actions)

    # Audit log recorded both creation and approval
    audit_types = {a.event_type for a in db.query(AuditLog).all()}
    assert "incident_created" in audit_types
    assert "approval_decision" in audit_types

    # Rollback works and logs audit
    rolled = asyncio.run(rollback_simulated_action(db, actions[0], "approver", "approver"))
    assert rolled.status == "rolled_back"

    # Verify sensitive field was redacted in stored events
    assert any(
        (ev.get("detail") or {}).get("password_used") == "[REDACTED]"
        for ev in (approved.raw_events or [])
    )

    # Markdown report distinguishes simulation & redaction
    md = render_markdown_report(approved, actions)
    assert "SIMULATED ONLY" in md
    assert "REPLAY" in md
    assert "redacted" in md.lower()

    # Assistant grounds answer in real score & facts
    ans = answer_question("Why is the risk score so high?", approved, 1, 0)
    assert str(approved.risk_score) in ans["reply"]
    assert ans["evidence_refs"]


def test_simulated_action_expiry_transition():
    db = _session()
    events = [SecurityEvent.model_validate(item) for item in SIMULATED_EVENTS]
    inc = asyncio.run(run_incident_pipeline(db, "Expiry test", events, source="simulated"))
    asyncio.run(decide_approval(db, inc, "approve", actor_id="approver", actor_role="approver"))
    act = db.query(SimulatedAction).first()
    act.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db.add(act)
    db.commit()
    refresh_action_expiries(db, [act])
    assert act.status == "expired"


def test_benign_control_stays_low_severity():
    db = _session()
    events = [SecurityEvent.model_validate(item) for item in BENIGN_CONTROL_EVENTS]
    inc = asyncio.run(run_incident_pipeline(db, "Benign control", events, source="simulated"))
    assert inc.risk_severity == "Low"
    assert inc.risk_score < 30
    assert inc.requires_approval is False


def test_api_rbac_and_quarantine_end_to_end(tmp_path):
    db_file = tmp_path / "test_armar.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine)

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(app)

        # Simulate incident (public demo trigger)
        sim = client.post("/api/incidents/simulate")
        assert sim.status_code == 201
        inc_id = sim.json()["id"]

        # Unauthenticated approval denied (401)
        unauth = client.post(f"/api/incidents/{inc_id}/approval", json={"decision": "approve"})
        assert unauth.status_code == 401

        # Viewer approval denied (403)
        viewer_login = client.post("/api/auth/login", json={"username": "viewer", "passcode": "armar-viewer"})
        assert viewer_login.status_code == 200
        v_token = viewer_login.json()["access_token"]
        forbidden = client.post(
            f"/api/incidents/{inc_id}/approval",
            headers={"Authorization": f"Bearer {v_token}"},
            json={"decision": "approve"},
        )
        assert forbidden.status_code == 403

        # Approver succeeds (200)
        app_login = client.post("/api/auth/login", json={"username": "approver", "passcode": "armar-approver"})
        assert app_login.status_code == 200
        a_token = app_login.json()["access_token"]
        ok = client.post(
            f"/api/incidents/{inc_id}/approval",
            headers={"Authorization": f"Bearer {a_token}"},
            json={"decision": "approve", "case_version": 1, "note": "Approved in test"},
        )
        assert ok.status_code == 200
        assert ok.json()["approval_status"] == "approved"

        # Markdown export works
        md_resp = client.get(f"/api/incidents/{inc_id}/report/markdown")
        assert md_resp.status_code == 200
        assert "ARMAR Incident Report" in md_resp.text

        # Quarantine accepts valid row and quarantines malformed row
        ing = client.post(
            "/api/events/ingest",
            headers={"X-Decoy-Key": "armar-local-decoy-key"},
            json={
                "events": [
                    {"bad_row": True},
                    {
                        "timestamp": "2026-12-22T05:00:00Z",
                        "event_type": "decoy_portal_view",
                        "source": "honeypot-admin-portal",
                        "source_ip": "198.51.100.55",
                        "asset": "decoy-admin-portal",
                        "detail": {"is_decoy": True},
                    },
                ]
            },
        )
        assert ing.status_code == 200
        assert ing.json()["ingested"] == 1
        assert ing.json()["quarantined"] == 1

        # Audit log is populated and read-only
        audit = client.get("/api/audit")
        assert audit.status_code == 200
        assert audit.json()["count"] >= 3
        assert client.delete("/api/audit").status_code in (404, 405)

        # Timeseries and policy endpoints respond
        assert client.get("/api/metrics/timeseries").status_code == 200
        assert client.get("/api/policy").status_code == 200
        assert client.get("/api/events").status_code == 200
        assert client.post("/api/assistant/chat", json={"message": "risk score", "incident_id": inc_id}).status_code == 200
    finally:
        app.dependency_overrides.clear()
