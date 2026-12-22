"""Checks for the human approval decision. Decisions are recorded, not executed."""

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Incident
from app.services.incident_service import ApprovalError, decide_approval


def _session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _incident(status: str = "pending_approval", approval_status: str = "pending") -> Incident:
    return Incident(
        id="incident-test",
        title="Test incident",
        source="simulated",
        status=status,
        approval_status=approval_status,
        raw_events=[],
        detections={},
        deception={},
        investigation={},
        intelligence={},
        risk={},
        response={"recommended_actions": []},
        report={},
        trace=[],
        errors=[],
    )


def test_approve_records_decision_and_executes_nothing():
    db = _session()
    incident = _incident()
    db.add(incident)
    db.commit()

    updated = asyncio.run(decide_approval(db, incident, "approve", "looks correct"))

    assert updated.status == "approved"
    assert updated.approval_status == "approved"
    assert updated.response["approval"]["decision"] == "approved"
    assert updated.response["approval"]["note"] == "looks correct"
    assert updated.response["approval"]["executed_actions"] == []
    assert updated.trace[-1]["action"] == "approval_decision"


def test_reject_records_dismissal():
    db = _session()
    incident = _incident()
    db.add(incident)
    db.commit()

    updated = asyncio.run(decide_approval(db, incident, "reject", None))

    assert updated.status == "dismissed"
    assert updated.approval_status == "rejected"


def test_incident_without_pending_approval_is_refused():
    db = _session()
    incident = _incident(status="analyzed", approval_status="not_required")
    db.add(incident)
    db.commit()

    with pytest.raises(ApprovalError):
        asyncio.run(decide_approval(db, incident, "approve", None))
