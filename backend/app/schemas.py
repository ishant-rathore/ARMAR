"""Pydantic request and response schemas for the ARMAR API."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class SecurityEvent(BaseModel):
    timestamp: datetime
    event_type: str = Field(min_length=1, max_length=100)
    source: str = Field(
        min_length=1,
        max_length=100,
        description="Event producer, e.g. 'system-monitor' or 'honeypot-admin-portal'.",
    )
    source_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(
        default=None,
        max_length=128,
        description="Username seen in the event. Decoy events must use synthetic names only.",
    )
    asset: str = Field(default="unknown", max_length=100)
    detail: dict[str, Any] = Field(default_factory=dict)


class IncidentCreate(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    events: list[SecurityEvent] = Field(min_length=1, max_length=1000)


class ApprovalDecision(BaseModel):
    """Human decision bound to an incident and optional optimistic case_version."""

    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=500)
    case_version: int | None = Field(default=None, ge=1)
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)


class IncidentNoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=600)
    category: Literal["review", "correction", "dismissal", "observation"] = "review"


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    passcode: str = Field(min_length=1, max_length=128)


class AssistantChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=600)
    incident_id: str | None = Field(default=None, max_length=64)


class DecoyEventBatch(BaseModel):
    events: list[SecurityEvent] = Field(min_length=1, max_length=50)


class DecoyTrapInfo(BaseModel):
    asset: str = Field(min_length=1, max_length=100)
    name: str | None = Field(default=None, max_length=100)
    url: str | None = Field(default=None, max_length=300)


class DecoyHeartbeat(BaseModel):
    traps: list[DecoyTrapInfo] = Field(min_length=1, max_length=20)


class IncidentListItem(BaseModel):
    id: str
    title: str
    source: str
    source_mode: str = "replay"
    status: str
    case_version: int = 1
    created_at: datetime
    updated_at: datetime | None = None
    risk_score: int | None
    risk_severity: str | None
    approval_status: str

    model_config = {"from_attributes": True}


class IncidentResponse(BaseModel):
    id: str
    title: str
    source: str
    source_mode: str = "replay"
    status: str
    case_version: int = 1
    created_at: datetime
    updated_at: datetime
    risk_score: int | None
    risk_severity: str | None
    requires_approval: bool
    approval_status: str
    dismiss_reason: str | None = None
    raw_events: list[dict[str, Any]]
    detections: dict[str, Any]
    deception: dict[str, Any]
    investigation: dict[str, Any]
    intelligence: dict[str, Any]
    risk: dict[str, Any]
    response: dict[str, Any]
    report: dict[str, Any]
    trace: list[dict[str, Any]]
    notes: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str]

    model_config = {"from_attributes": True}
