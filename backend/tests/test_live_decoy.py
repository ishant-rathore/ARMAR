"""Checks for live decoy event ingestion and the trap registry."""

import asyncio

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.schemas import SecurityEvent
from app.services.decoy_service import list_traps, register_heartbeat
from app.services.incident_service import ingest_decoy_event


def _session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _decoy_event(
    event_type: str,
    source_ip: str = "198.51.100.77",
    timestamp: str = "2026-12-21T12:00:00Z",
) -> SecurityEvent:
    return SecurityEvent(
        timestamp=timestamp,
        event_type=event_type,
        source="honeypot-admin-portal",
        source_ip=source_ip,
        user="admin",
        asset="decoy-admin-portal",
        detail={"is_decoy": True},
    )


def test_decoy_events_from_same_ip_join_one_incident_and_raise_risk():
    db = _session()

    first = asyncio.run(ingest_decoy_event(db, _decoy_event("decoy_login_attempt")))
    first_score = first.risk_score
    first_id = first.id

    second = asyncio.run(
        ingest_decoy_event(db, _decoy_event("decoy_login_success", timestamp="2026-12-21T12:00:05Z"))
    )

    assert second.id == first_id
    assert len(second.raw_events) == 2
    assert second.risk_score > first_score
    assert second.deception["interaction_count"] == 2

    other = asyncio.run(ingest_decoy_event(db, _decoy_event("decoy_login_attempt", source_ip="198.51.100.99")))
    assert other.id != second.id


def test_heartbeat_registers_traps_and_counts_events():
    db = _session()
    asyncio.run(ingest_decoy_event(db, _decoy_event("decoy_login_success")))
    register_heartbeat(
        db,
        [
            {"asset": "decoy-admin-portal", "name": "Admin Portal", "url": "http://127.0.0.1:8081/portal"},
            {"asset": "decoy-ssh", "name": "SSH Endpoint", "url": "tcp://127.0.0.1:2222"},
        ],
    )

    traps = {trap["asset"]: trap for trap in list_traps(db)}

    portal = traps["decoy-admin-portal"]
    assert portal["status"] == "armed"
    assert portal["engagement"] == 1
    assert portal["connections"] == 1
    assert portal["absorption"] == 1
    assert len(portal["series"]) == 12

    assert traps["decoy-ssh"]["status"] == "armed"
    assert traps["decoy-ssh"]["engagement"] == 0
