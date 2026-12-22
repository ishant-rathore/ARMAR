"""Secret/PII redaction and stable event identity helpers (DATA-01, NFR-008, FR-004)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

SENSITIVE_KEYS = {
    "password",
    "password_used",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "ssn",
    "credit_card",
}


def sanitize_payload(value: Any) -> Any:
    """Recursively redact sensitive fields before persistence, LLM context, UI, or export."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = sanitize_payload(item)
        return sanitized
    if isinstance(value, list):
        return [sanitize_payload(item) for item in value]
    if isinstance(value, str):
        for prefix in ("sk-", "ghp_", "AKIA", "Bearer "):
            if prefix in value and len(value) > 16:
                return "[REDACTED]"
    return value


def compute_event_id(event: dict[str, Any]) -> str:
    """Generate a deterministic opaque ID for idempotent replay deduplication."""
    if event.get("event_id"):
        return str(event["event_id"])
    canonical = json.dumps(
        {
            "timestamp": str(event.get("timestamp") or ""),
            "event_type": str(event.get("event_type") or ""),
            "source": str(event.get("source") or ""),
            "source_ip": str(event.get("source_ip") or ""),
            "user": str(event.get("user") or ""),
            "asset": str(event.get("asset") or ""),
            "detail": event.get("detail") or {},
        },
        sort_keys=True,
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"evt_{digest}"


def normalize_event(event: dict[str, Any], source_mode: str = "replay") -> dict[str, Any]:
    """Attach stable event_id, provenance, source_mode, and redact sensitive detail keys."""
    sanitized = dict(event)
    sanitized["detail"] = sanitize_payload(event.get("detail") or {})
    sanitized["event_id"] = compute_event_id(sanitized)
    sanitized["source_mode"] = event.get("source_mode") or source_mode
    sanitized["provenance_ref"] = f"{sanitized.get('source', 'unknown')}::{sanitized.get('asset', 'unknown')}"
    return sanitized
