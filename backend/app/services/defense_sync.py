"""Real website-scoped defense enforcement sync.

Pushes active block_source_ip, rate_limit_source_ip, and terminate_session
records to the protected website (the ARMAR-connected demo store / lab on
localhost:3001). Enforcement happens at the website application layer:
HTTP 403 block, 429 rate limit, 401 session revoke. Never executes host OS
firewall commands or touches external networks.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import RealControl, SimulatedAction


def sync_controls_to_lab(db: Session) -> dict[str, Any]:
    """Compute active website-scoped controls and push them to the protected site."""
    settings = get_settings()
    now = datetime.now(timezone.utc)

    blocked_ips: set[str] = set()
    rate_limited_ips: set[str] = set()
    terminated_sessions: set[str] = set()

    # Approved actions (ledger rows) — kept in sync for backward compatibility.
    active_rows = db.scalars(
        select(SimulatedAction).where(SimulatedAction.status == "simulated_applied")
    ).all()
    for row in active_rows:
        expires = row.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires is not None and expires <= now:
            continue
        _add_control(row.action_type, row.target, blocked_ips, rate_limited_ips, terminated_sessions)

    # Real enforcement ledger rows (auto low-impact + approved high-impact).
    real_rows = db.scalars(select(RealControl).where(RealControl.status == "active")).all()
    for row in real_rows:
        expires = row.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires is not None and expires <= now:
            row.status = "expired"
            db.add(row)
            continue
        _add_control(row.action_type, row.target, blocked_ips, rate_limited_ips, terminated_sessions)
    db.commit()

    payload = {
        "blocked_ips": sorted(blocked_ips),
        "rate_limited_ips": sorted(rate_limited_ips),
        "terminated_sessions": sorted(terminated_sessions),
    }

    lab_url = settings.test_lab_url.rstrip("/")
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.post(
                f"{lab_url}/armar/controls",
                headers={"X-Decoy-Key": settings.armar_decoy_key},
                json=payload,
            )
            ok = resp.status_code < 400
            return {
                "enforced_on_site": ok,
                "enforcement_layer": "website_application",
                "site_url": lab_url,
                "http_status": resp.status_code,
                "controls": payload,
                "error": None if ok else f"Site returned HTTP {resp.status_code}",
            }
    except Exception as exc:
        return {
            "enforced_on_site": False,
            "enforcement_layer": "website_application",
            "site_url": lab_url,
            "http_status": None,
            "controls": payload,
            "error": str(exc)[:180],
        }


def _add_control(
    action_type: str,
    target: str,
    blocked_ips: set[str],
    rate_limited_ips: set[str],
    terminated_sessions: set[str],
) -> None:
    target = str(target or "").strip()
    if not target:
        return
    if action_type == "block_source_ip":
        blocked_ips.add(target)
    elif action_type == "rate_limit_source_ip":
        rate_limited_ips.add(target)
    elif action_type == "terminate_session":
        terminated_sessions.add(target)
