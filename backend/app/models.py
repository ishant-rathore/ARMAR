"""SQLAlchemy models for ARMAR.

Includes Incident (with optimistic case_version & source_mode), DecoyService,
append-only AuditLog, mock containment SimulatedAction ledger, and
QuarantinedEvent for rejected/malformed ingest rows.
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    source: Mapped[str] = mapped_column(String(50), default="api")
    source_mode: Mapped[str] = mapped_column(String(20), default="replay")
    status: Mapped[str] = mapped_column(String(50), default="running")
    case_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )

    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    approval_status: Mapped[str] = mapped_column(String(20), default="not_required")
    dismiss_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)

    raw_events: Mapped[list] = mapped_column(JSON, default=list)
    detections: Mapped[dict] = mapped_column(JSON, default=dict)
    deception: Mapped[dict] = mapped_column(JSON, default=dict)
    investigation: Mapped[dict] = mapped_column(JSON, default=dict)
    intelligence: Mapped[dict] = mapped_column(JSON, default=dict)
    risk: Mapped[dict] = mapped_column(JSON, default=dict)
    response: Mapped[dict] = mapped_column(JSON, default=dict)
    report: Mapped[dict] = mapped_column(JSON, default=dict)
    trace: Mapped[list] = mapped_column(JSON, default=list)
    notes: Mapped[list] = mapped_column(JSON, default=list)
    errors: Mapped[list] = mapped_column(JSON, default=list)


class DecoyService(Base):
    """A decoy trap that sends heartbeats to the API. Registered by the decoy service."""

    __tablename__ = "decoy_services"

    asset: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    url: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[str] = mapped_column(String(20), default="armed")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    """Application-level append-only audit trail. No edit/delete endpoints are exposed."""

    __tablename__ = "audit_logs"

    audit_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    actor_id: Mapped[str] = mapped_column(String(100))
    actor_role: Mapped[str] = mapped_column(String(30))
    event_type: Mapped[str] = mapped_column(String(80), index=True)
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    correlation_id: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(40))
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class SimulatedAction(Base):
    """Mock containment ledger (SIMULATION ONLY — never mutates host firewall)."""

    __tablename__ = "simulated_actions"
    __table_args__ = (
        UniqueConstraint("incident_id", "action_type", "target", name="uq_sim_action_target"),
    )

    action_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(36), index=True)
    case_version: Mapped[int] = mapped_column(Integer, default=1)
    action_type: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(160))
    ttl_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    status: Mapped[str] = mapped_column(String(30), default="simulated_applied")
    simulation_only: Mapped[bool] = mapped_column(Boolean, default=True)
    approved_by: Mapped[str] = mapped_column(String(100))
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_by: Mapped[str | None] = mapped_column(String(100), nullable=True)


class RealControl(Base):
    """Real application-level enforcement applied on the protected website.

    Approved/auto actions are pushed to the protected site's edge (HTTP 403 block,
    429 rate limit, 401 session revoke). No host firewall or OS state is mutated.
    """

    __tablename__ = "real_controls"
    __table_args__ = (
        UniqueConstraint("incident_id", "action_type", "target", name="uq_real_control_target"),
    )

    control_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(36), index=True)
    action_type: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(160))
    site_url: Mapped[str] = mapped_column(String(300), default="http://localhost:3001")
    status: Mapped[str] = mapped_column(String(30), default="active")
    applied_by: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text, nullable=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_by: Mapped[str | None] = mapped_column(String(100), nullable=True)


class QuarantinedEvent(Base):
    """Malformed or rejected incoming telemetry preserved safely without blocking ingestion."""

    __tablename__ = "quarantined_events"

    quarantine_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reason: Mapped[str] = mapped_column(String(300))
    source: Mapped[str] = mapped_column(String(100), default="unknown")
    payload_preview: Mapped[str] = mapped_column(Text, default="")


class ConnectedWebsite(Base):
    """Registered target websites verified via real reachability/heartbeat checks (Module B)."""

    __tablename__ = "connected_websites"

    site_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    url: Mapped[str] = mapped_column(String(300), unique=True)
    asset_id: Mapped[str] = mapped_column(String(100), default="vuln-test-lab")
    env_type: Mapped[str] = mapped_column(String(40), default="isolated_lab")
    monitoring_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    auth_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="disconnected")
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AIConfig(Base):
    """Encrypted backend-only Gemini API configuration (Module E)."""

    __tablename__ = "ai_configs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    provider: Mapped[str] = mapped_column(String(40), default="google_gemini")
    model: Mapped[str] = mapped_column(String(80), default="gemini-3.5-flash-lite")
    api_key_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_test_status: Mapped[str] = mapped_column(String(30), default="unconfigured")
    last_test_error: Mapped[str | None] = mapped_column(String(400), nullable=True)
    last_connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class FeedbackEntry(Base):
    """Analyst feedback (FP/FN/TP) stored for rule-based adaptation (Module H)."""

    __tablename__ = "feedback_entries"

    feedback_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(36), index=True)
    label: Mapped[str] = mapped_column(String(30))
    note: Mapped[str] = mapped_column(Text, default="")
    actor_id: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class RuleProposal(Base):
    """Versioned detection threshold proposal requiring admin approval (Module H)."""

    __tablename__ = "rule_proposals"

    proposal_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    version: Mapped[str] = mapped_column(String(20))
    description: Mapped[str] = mapped_column(Text)
    auth_failure_threshold: Mapped[int] = mapped_column(Integer, default=3)
    approval_threshold: Mapped[int] = mapped_column(Integer, default=80)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    proposed_by: Mapped[str] = mapped_column(String(100))
    approved_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    eval_summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DetectionTestRun(Base):
    """Evidence-verified Detection Lab test execution history (Module F)."""

    __tablename__ = "detection_test_runs"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    test_id: Mapped[str] = mapped_column(String(60), index=True)
    test_name: Mapped[str] = mapped_column(String(140))
    target_url: Mapped[str] = mapped_column(String(200))
    endpoint: Mapped[str] = mapped_column(String(160))
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detection_status: Mapped[str] = mapped_column(String(20))
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    defense_action: Mapped[str | None] = mapped_column(String(120), nullable=True)
    evidence_summary: Mapped[str] = mapped_column(Text, default="")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
