"""Connected Website Management routes with REAL reachability & heartbeat checks (Module B)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import Actor, require_permission
from ..config import get_settings
from ..crypto_store import encrypt_secret
from ..database import get_db
from ..models import ConnectedWebsite, Incident
from ..services.audit_service import record_audit

router = APIRouter(prefix="/websites", tags=["websites"])


class WebsiteCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    url: str = Field(min_length=7, max_length=300)
    asset_id: str | None = Field(default=None, max_length=100)
    env_type: str = Field(default="isolated_lab", max_length=40)
    monitoring_enabled: bool = True
    auth_token: str | None = Field(default=None, max_length=200)


class WebsitePatch(BaseModel):
    monitoring_enabled: bool


def _seed_default_lab(db: Session) -> None:
    """Register the local ARMAR Vulnerability Testing Lab entry if none exists."""
    settings = get_settings()
    default_url = "http://localhost:3001"
    existing = db.scalar(select(ConnectedWebsite).where(ConnectedWebsite.url == default_url))
    if existing is None:
        db.add(
            ConnectedWebsite(
                site_id="site_vuln_lab",
                name="NexusMart Demo Ecommerce Store",
                url=default_url,
                asset_id="vuln-test-lab",
                env_type="isolated_lab",
                monitoring_enabled=True,
                status="disconnected",
                last_error="Not yet verified — click Verify Connection.",
            )
        )
        db.commit()
    elif existing.name == "ARMAR Vulnerability Testing Lab":
        existing.name = "NexusMart Demo Ecommerce Store"
        db.commit()


def _threat_counts_by_asset(db: Session) -> dict[str, int]:
    counts: dict[str, int] = {}
    incidents = db.scalars(select(Incident)).all()
    for inc in incidents:
        seen_assets: set[str] = set()
        for ev in inc.raw_events or []:
            asset = str(ev.get("asset") or "")
            if asset:
                seen_assets.add(asset)
        for asset in seen_assets:
            counts[asset] = counts.get(asset, 0) + 1
    return counts


async def _verify_site(db: Session, site: ConnectedWebsite) -> ConnectedWebsite:
    """Run an actual HTTP reachability & ARMAR integration check against the website URL."""
    now = datetime.now(timezone.utc)
    site.last_checked_at = now
    parsed = urlparse(site.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        site.status = "error"
        site.last_error = "Invalid URL scheme or host."
        db.add(site)
        db.commit()
        return site

    # Check ARMAR integration health endpoint first, fallback to base URL reachability.
    health_url = f"{site.url.rstrip('/')}/armar/health"
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(health_url)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "ok" and data.get("asset"):
                    site.status = "connected"
                    site.last_heartbeat_at = now
                    site.last_error = None
                    site.asset_id = str(data.get("asset"))[:100]
                    db.add(site)
                    db.commit()
                    db.refresh(site)
                    return site
            # Base reachability check without ARMAR telemetry endpoint
            base_resp = await client.get(site.url)
            site.status = "disconnected"
            site.last_error = (
                f"Site reachable (HTTP {base_resp.status_code}), but ARMAR telemetry endpoint /armar/health unavailable."
            )
    except Exception as exc:
        site.status = "disconnected"
        site.last_error = f"Unreachable: {str(exc)[:180]}"

    db.add(site)
    db.commit()
    db.refresh(site)
    return site


def _serialize(site: ConnectedWebsite, counts: dict[str, int]) -> dict[str, Any]:
    return {
        "site_id": site.site_id,
        "name": site.name,
        "url": site.url,
        "asset_id": site.asset_id,
        "env_type": site.env_type,
        "monitoring_enabled": site.monitoring_enabled,
        "status": site.status,
        "detected_threats": counts.get(site.asset_id, 0),
        "last_checked_at": site.last_checked_at.isoformat() if site.last_checked_at else None,
        "last_heartbeat_at": site.last_heartbeat_at.isoformat() if site.last_heartbeat_at else None,
        "last_error": site.last_error,
        "has_credentials": bool(site.auth_token_encrypted),
    }


@router.get("")
def list_websites(db: Session = Depends(get_db)) -> dict[str, Any]:
    _seed_default_lab(db)
    sites = db.scalars(select(ConnectedWebsite).order_by(ConnectedWebsite.created_at.asc())).all()
    counts = _threat_counts_by_asset(db)
    return {"websites": [_serialize(s, counts) for s in sites], "count": len(sites)}


@router.post("", status_code=status.HTTP_201_CREATED)
async def add_website(
    payload: WebsiteCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("investigate")),
) -> dict[str, Any]:
    clean_url = payload.url.strip().rstrip("/")
    parsed = urlparse(clean_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Enter a valid http:// or https:// URL.")
    existing = db.scalar(select(ConnectedWebsite).where(ConnectedWebsite.url == clean_url))
    if existing is not None:
        raise HTTPException(status_code=409, detail="Website URL is already registered.")
    site = ConnectedWebsite(
        site_id=f"site_{uuid.uuid4().hex[:12]}",
        name=payload.name.strip(),
        url=clean_url,
        asset_id=(payload.asset_id or f"asset-{uuid.uuid4().hex[:6]}").strip(),
        env_type=payload.env_type.strip(),
        monitoring_enabled=payload.monitoring_enabled,
        auth_token_encrypted=encrypt_secret(payload.auth_token.strip()) if payload.auth_token else None,
        status="disconnected",
    )
    db.add(site)
    db.commit()
    db.refresh(site)
    site = await _verify_site(db, site)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="website_added",
        outcome=site.status,
        details={"site_id": site.site_id, "url": site.url, "name": site.name},
        commit=True,
    )
    return _serialize(site, _threat_counts_by_asset(db))


@router.post("/{site_id}/verify")
async def verify_website(site_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    _seed_default_lab(db)
    site = db.get(ConnectedWebsite, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Website not found")
    site = await _verify_site(db, site)
    return _serialize(site, _threat_counts_by_asset(db))


@router.patch("/{site_id}")
def update_website(
    site_id: str,
    payload: WebsitePatch,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("investigate")),
) -> dict[str, Any]:
    site = db.get(ConnectedWebsite, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Website not found")
    site.monitoring_enabled = payload.monitoring_enabled
    db.add(site)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="website_monitoring_toggled",
        outcome="enabled" if payload.monitoring_enabled else "paused",
        details={"site_id": site.site_id, "url": site.url},
    )
    db.commit()
    db.refresh(site)
    return _serialize(site, _threat_counts_by_asset(db))


@router.delete("/{site_id}")
def delete_website(
    site_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(require_permission("admin")),
) -> dict[str, Any]:
    site = db.get(ConnectedWebsite, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Website not found")
    db.delete(site)
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="website_removed",
        outcome="removed",
        details={"site_id": site_id, "url": site.url},
    )
    db.commit()
    return {"ok": True, "removed": site_id}
