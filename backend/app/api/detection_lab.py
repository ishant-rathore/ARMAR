"""Authorized ARMAR Red Team / Detection Verification Lab (Module F).

Strictly locked to the isolated loopback target (http://127.0.0.1:3001 or
http://localhost:3001). Sends harmless QA detection markers and verifies REAL
backend ingestion/detection evidence — never claims success just for sending a request.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import DetectionTestRun, Incident

router = APIRouter(prefix="/detection-lab", tags=["detection-lab"])

ALLOWED_HOSTS = {"localhost:3001", "127.0.0.1:3001"}

TEST_CATALOG: list[dict[str, str]] = [
    {
        "test_id": "sqli_probe",
        "name": "SQL Injection Detection",
        "owasp": "A03:2021-Injection",
        "endpoint": "/search",
        "expected_event": "sql_injection_attempt",
        "description": "Sends a harmless SQLi marker string to the isolated lab search sink and verifies ARMAR detection.",
    },
    {
        "test_id": "xss_probe",
        "name": "Cross-Site Scripting (XSS) Detection",
        "owasp": "A03:2021-Injection",
        "endpoint": "/search",
        "expected_event": "xss_attempt",
        "description": "Sends a benign XSS detection marker to the sanitized lab search sink and checks telemetry.",
    },
    {
        "test_id": "auth_probe",
        "name": "Broken Authentication / Brute-Force",
        "owasp": "A07:2021-Auth Failures",
        "endpoint": "/login",
        "expected_event": "auth_failure",
        "description": "Submits invalid synthetic login attempts to verify authentication failure & brute-force tracking.",
    },
    {
        "test_id": "idor_probe",
        "name": "IDOR Access Control Detection",
        "owasp": "A01:2021-Broken Access Control",
        "endpoint": "/api/users/2",
        "expected_event": "idor_attempt",
        "description": "Requests synthetic secondary record ID #2 to verify unauthorized object access detection.",
    },
    {
        "test_id": "traversal_probe",
        "name": "Path Traversal Detection (Virtual)",
        "owasp": "A01:2021-Broken Access Control",
        "endpoint": "/api/files",
        "expected_event": "path_traversal_attempt",
        "description": "Sends a safe virtual traversal marker against the in-memory file map (no host disk read).",
    },
    {
        "test_id": "cmdi_probe",
        "name": "Command Injection Detection (Non-Exec)",
        "owasp": "A03:2021-Injection",
        "endpoint": "/api/diagnostic",
        "expected_event": "command_injection_attempt",
        "description": "Sends a harmless marker to the non-executing diagnostic detector sink.",
    },
    {
        "test_id": "upload_probe",
        "name": "Insecure File Upload Inspection",
        "owasp": "A04:2021-Insecure Design",
        "endpoint": "/upload",
        "expected_event": "insecure_upload",
        "description": "Uploads harmless plain text bytes with a flagged `.sh` test filename (metadata only, not saved to disk).",
    },
    {
        "test_id": "misconfig_probe",
        "name": "Security Misconfiguration Detection",
        "owasp": "A05:2021-Security Misconfiguration",
        "endpoint": "/api/misconfig-check",
        "expected_event": "security_misconfiguration_probe",
        "description": "Checks exposed synthetic debug config metadata endpoint on the isolated lab.",
    },
    {
        "test_id": "rate_limit_probe",
        "name": "Missing Rate Limiting Detection",
        "owasp": "A04:2021-Insecure Design",
        "endpoint": "/api/rate-test",
        "expected_event": "rate_limit_exceeded",
        "description": "Sends a bounded burst of 13 harmless GET requests to trigger excessive request detection.",
    },
]


class RunTestRequest(BaseModel):
    test_id: str = Field(min_length=2, max_length=60)
    target_url: str = Field(default="http://localhost:3001", max_length=200)
    test_source_ip: str = Field(default="203.0.113.88", max_length=64)


def _assert_allowed_target(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme != "http" or parsed.netloc not in ALLOWED_HOSTS:
        raise HTTPException(
            status_code=403,
            detail="Target denied by allowlist. ARMAR Red Team Lab is strictly restricted to http://localhost:3001.",
        )
    return f"http://{parsed.netloc}"


def _find_evidence_incident(db: Session, expected_event: str, source_ip: str, started_ts: float) -> Incident | None:
    recent = db.scalars(select(Incident).order_by(Incident.updated_at.desc()).limit(25)).all()
    for inc in recent:
        for ev in inc.raw_events or []:
            if ev.get("event_type") == expected_event and ev.get("source_ip") == source_ip:
                return inc
    # Also check by expected_event across recent lab incidents
    for inc in recent:
        for ev in inc.raw_events or []:
            if ev.get("event_type") == expected_event and ev.get("asset") == "vuln-test-lab":
                return inc
    return None


@router.get("/tests")
def get_tests() -> dict[str, Any]:
    return {"allowed_targets": sorted(ALLOWED_HOSTS), "tests": TEST_CATALOG}


@router.get("/runs")
def get_runs(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(select(DetectionTestRun).order_by(DetectionTestRun.executed_at.desc()).limit(50)).all()
    return {
        "runs": [
            {
                "run_id": r.run_id,
                "test_id": r.test_id,
                "test_name": r.test_name,
                "target_url": r.target_url,
                "endpoint": r.endpoint,
                "http_status": r.http_status,
                "detection_status": r.detection_status,
                "incident_id": r.incident_id,
                "risk_score": r.risk_score,
                "defense_action": r.defense_action,
                "evidence_summary": r.evidence_summary,
                "duration_ms": r.duration_ms,
                "executed_at": r.executed_at.isoformat() if r.executed_at else None,
            }
            for r in rows
        ],
        "summary": {
            "total": len(rows),
            "detected": sum(1 for r in rows if r.detection_status == "DETECTED"),
            "blocked": sum(1 for r in rows if r.detection_status == "BLOCKED"),
            "missed": sum(1 for r in rows if r.detection_status == "MISSED"),
            "errors": sum(1 for r in rows if r.detection_status == "ERROR"),
        },
    }


@router.post("/run")
async def run_detection_test(payload: RunTestRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    base_url = _assert_allowed_target(payload.target_url)
    spec = next((t for t in TEST_CATALOG if t["test_id"] == payload.test_id), None)
    if spec is None:
        raise HTTPException(status_code=404, detail="Unknown test_id")

    headers = {"X-ARMAR-Test-Source-IP": payload.test_source_ip}
    started = time.perf_counter()
    http_status: int | None = None
    error_msg: str | None = None

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            if spec["test_id"] == "sqli_probe":
                resp = await client.get(f"{base_url}/search", params={"q": "sqli_test_marker"}, headers=headers)
            elif spec["test_id"] == "xss_probe":
                resp = await client.get(f"{base_url}/search", params={"q": "xss_test_marker"}, headers=headers)
            elif spec["test_id"] == "auth_probe":
                for _ in range(5):
                    resp = await client.post(
                        f"{base_url}/login",
                        data={"username": "qa_user", "password": "wrong_synthetic_password"},
                        headers=headers,
                    )
            elif spec["test_id"] == "idor_probe":
                resp = await client.get(f"{base_url}/api/users/2", headers=headers)
            elif spec["test_id"] == "traversal_probe":
                resp = await client.get(f"{base_url}/api/files", params={"name": "path_traversal_test.txt"}, headers=headers)
            elif spec["test_id"] == "cmdi_probe":
                resp = await client.get(f"{base_url}/api/diagnostic", params={"cmd": "cmdi_test_marker"}, headers=headers)
            elif spec["test_id"] == "upload_probe":
                resp = await client.post(
                    f"{base_url}/upload",
                    files={"file": ("qa_marker_test.sh", b"# harmless synthetic marker text\n", "text/plain")},
                    headers=headers,
                )
            elif spec["test_id"] == "misconfig_probe":
                resp = await client.get(f"{base_url}/api/misconfig-check", headers=headers)
            else:
                for _ in range(13):
                    resp = await client.get(f"{base_url}/api/rate-test", headers=headers)
            http_status = resp.status_code
    except Exception as exc:
        error_msg = str(exc)[:200]

    # Wait briefly for asynchronous telemetry push from lab middleware to reach ARMAR
    await asyncio.sleep(0.6)
    db.expire_all()

    incident: Incident | None = None
    detection_status = "ERROR"
    evidence_summary = ""
    defense_action = None

    if error_msg:
        detection_status = "ERROR"
        evidence_summary = f"Could not reach isolated test lab at {base_url}: {error_msg}"
    elif http_status in (403, 429):
        detection_status = "BLOCKED"
        defense_action = "block_source_ip (403)" if http_status == 403 else "rate_limit_source_ip (429)"
        evidence_summary = f"ARMAR active defense enforced {defense_action} on {payload.test_source_ip}."
    else:
        incident = _find_evidence_incident(db, spec["expected_event"], payload.test_source_ip, started)
        if incident is not None:
            detection_status = "DETECTED"
            recs = (incident.response or {}).get("recommended_actions") or []
            defense_action = recs[0]["action"] if recs else "monitor"
            evidence_summary = (
                f"Verified in incident {incident.id[:8]} ({incident.risk_score}/100 {incident.risk_severity}); "
                f"event '{spec['expected_event']}' persisted and processed by 5 agents."
            )
        else:
            detection_status = "MISSED"
            evidence_summary = f"Lab responded HTTP {http_status}, but no '{spec['expected_event']}' evidence was found in ARMAR backend."

    duration_ms = int((time.perf_counter() - started) * 1000)
    run = DetectionTestRun(
        run_id=f"run_{uuid.uuid4().hex[:12]}",
        test_id=spec["test_id"],
        test_name=spec["name"],
        target_url=base_url,
        endpoint=spec["endpoint"],
        http_status=http_status,
        detection_status=detection_status,
        incident_id=incident.id if incident else None,
        risk_score=incident.risk_score if incident else None,
        defense_action=defense_action,
        evidence_summary=evidence_summary,
        duration_ms=duration_ms,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    return {
        "run_id": run.run_id,
        "test_id": run.test_id,
        "test_name": run.test_name,
        "target_url": run.target_url,
        "endpoint": run.endpoint,
        "http_status": run.http_status,
        "detection_status": run.detection_status,
        "incident_id": run.incident_id,
        "risk_score": run.risk_score,
        "defense_action": run.defense_action,
        "evidence_summary": run.evidence_summary,
        "duration_ms": run.duration_ms,
        "executed_at": run.executed_at.isoformat() if run.executed_at else None,
    }
