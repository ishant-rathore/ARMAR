"""Decoy trap registry: heartbeats from the decoy service and live trap statistics."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import ConnectedWebsite, DecoyService, Incident

# Display names for known decoy assets.
TRAP_NAMES: dict[str, str] = {
    "decoy-admin-portal": "Admin Portal",
    "decoy-db": "Decoy Database",
    "decoy-ssh": "SSH Endpoint",
    "vuln-test-lab": "ARMAR Vulnerability Testing Lab",
}

# Events that show the attacker acted inside the decoy (not only touched it).
ABSORPTION_EVENT_TYPES = {"decoy_login_success", "decoy_data_access"}

# Sparkline buckets: one per minute, ending at the latest captured event.
SERIES_BUCKETS = 12


def register_heartbeat(db: Session, traps: list[dict[str, Any]]) -> None:
    """Create or refresh trap rows from a decoy service heartbeat."""
    now = datetime.now(timezone.utc)
    for trap in traps:
        asset = trap["asset"]
        row = db.get(DecoyService, asset)
        if row is None:
            row = DecoyService(asset=asset)
        row.name = trap.get("name") or TRAP_NAMES.get(asset, asset)
        row.url = trap.get("url") or ""
        row.status = "armed"
        row.last_seen_at = now
        db.add(row)
        # Real heartbeat from a registered website marks that asset as connected.
        site = db.scalar(select(ConnectedWebsite).where(ConnectedWebsite.asset_id == asset))
        if site is not None:
            site.last_heartbeat_at = now
            site.last_checked_at = now
            site.status = "connected"
            site.last_error = None
            db.add(site)
    db.commit()


def _parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _collect_stats(db: Session) -> dict[str, dict[str, Any]]:
    """Count decoy events per trap asset across all stored incidents."""
    stats: dict[str, dict[str, Any]] = {}
    incidents = db.scalars(select(Incident)).all()
    for incident in incidents:
        for event in incident.raw_events or []:
            asset = event.get("asset")
            if asset not in TRAP_NAMES:
                continue
            entry = stats.setdefault(asset, {"engagement": 0, "ips": set(), "absorption": 0, "times": []})
            entry["engagement"] += 1
            if event.get("source_ip"):
                entry["ips"].add(event["source_ip"])
            if event.get("event_type") in ABSORPTION_EVENT_TYPES:
                entry["absorption"] += 1
            timestamp = _parse_ts(event.get("timestamp"))
            if timestamp is not None:
                entry["times"].append(timestamp)
    return stats


def _series(timestamps: list[datetime]) -> list[int]:
    buckets = [0] * SERIES_BUCKETS
    if not timestamps:
        return buckets
    latest = max(timestamps)
    for timestamp in timestamps:
        minutes_ago = int((latest - timestamp).total_seconds() // 60)
        index = SERIES_BUCKETS - 1 - minutes_ago
        if 0 <= index < SERIES_BUCKETS:
            buckets[index] += 1
    return buckets


def list_traps(db: Session) -> list[dict[str, Any]]:
    """Return registered traps plus any trap seen only in stored events (marked offline)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    stats = _collect_stats(db)
    traps: list[dict[str, Any]] = []
    listed: set[str] = set()

    rows = db.scalars(select(DecoyService).order_by(DecoyService.name)).all()
    for row in rows:
        last_seen = row.last_seen_at
        if last_seen is not None and last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        online = (
            last_seen is not None
            and (now - last_seen).total_seconds() <= settings.decoy_heartbeat_ttl_seconds
        )
        entry = stats.get(row.asset, {"engagement": 0, "ips": set(), "absorption": 0, "times": []})
        traps.append(
            {
                "asset": row.asset,
                "name": row.name,
                "url": row.url,
                "status": "armed" if online else "offline",
                "last_seen_at": last_seen.isoformat() if last_seen else None,
                "engagement": entry["engagement"],
                "connections": len(entry["ips"]),
                "absorption": entry["absorption"],
                "series": _series(entry["times"]),
            }
        )
        listed.add(row.asset)

    # Traps seen in events but never registered (for example simulated events only).
    for asset, entry in sorted(stats.items()):
        if asset in listed:
            continue
        traps.append(
            {
                "asset": asset,
                "name": TRAP_NAMES.get(asset, asset),
                "url": "",
                "status": "offline",
                "last_seen_at": None,
                "engagement": entry["engagement"],
                "connections": len(entry["ips"]),
                "absorption": entry["absorption"],
                "series": _series(entry["times"]),
            }
        )
    return traps
