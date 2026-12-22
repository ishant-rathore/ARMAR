"""Scoped demo authentication and RBAC using HMAC-SHA256 signed tokens.

No external JWT dependency required. Demo credentials are synthetic and strictly
for local hackathon evaluation. Enforces least privilege per PRD §5 / §16 IAM-01.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, Header, HTTPException, status

from .config import get_settings

Role = Literal["viewer", "analyst", "approver", "admin"]

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "viewer": ["read"],
    "analyst": ["read", "investigate", "simulate", "annotate"],
    "approver": ["read", "investigate", "approve", "reject", "rollback"],
    "admin": ["read", "investigate", "simulate", "annotate", "approve", "reject", "rollback", "admin", "reset"],
}

# Synthetic local demo accounts only (never real credentials).
DEMO_USERS: dict[str, dict[str, str]] = {
    "viewer": {"passcode": "armar-viewer", "role": "viewer", "display_name": "SOC Viewer (Read-Only)"},
    "analyst": {"passcode": "armar-analyst", "role": "analyst", "display_name": "SOC Analyst"},
    "approver": {"passcode": "armar-approver", "role": "approver", "display_name": "SOC Lead / Approver"},
    "admin": {"passcode": "armar-admin", "role": "admin", "display_name": "Platform Administrator"},
}

TOKEN_TTL_SECONDS = 8 * 3600


@dataclass(frozen=True)
class Actor:
    user_id: str
    role: str
    display_name: str
    permissions: list[str]
    authenticated: bool


def _b64_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode((raw + padding).encode("ascii"))


def _sign(payload_b64: str) -> str:
    secret = get_settings().armar_auth_secret.encode("utf-8")
    digest = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return _b64_encode(digest)


def issue_token(username: str) -> tuple[str, Actor, int]:
    record = DEMO_USERS[username]
    exp = int(time.time()) + TOKEN_TTL_SECONDS
    payload = {
        "sub": username,
        "role": record["role"],
        "name": record["display_name"],
        "exp": exp,
    }
    payload_b64 = _b64_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    token = f"{payload_b64}.{_sign(payload_b64)}"
    actor = Actor(
        user_id=username,
        role=record["role"],
        display_name=record["display_name"],
        permissions=ROLE_PERMISSIONS[record["role"]],
        authenticated=True,
    )
    return token, actor, exp


def verify_token(token: str) -> Actor:
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed auth token")
    payload_b64, sig = parts
    expected_sig = _sign(payload_b64)
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid auth token signature")
    try:
        payload = json.loads(_b64_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload") from exc
    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Auth token expired")
    role = str(payload.get("role", "viewer"))
    if role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown role")
    return Actor(
        user_id=str(payload["sub"]),
        role=role,
        display_name=str(payload.get("name", payload["sub"])),
        permissions=ROLE_PERMISSIONS[role],
        authenticated=True,
    )


def authenticate_demo_user(username: str, passcode: str) -> tuple[str, Actor, int] | None:
    record = DEMO_USERS.get(username)
    if not record:
        return None
    if not hmac.compare_digest(record["passcode"], passcode):
        return None
    return issue_token(username)


def get_optional_actor(authorization: str | None = Header(default=None)) -> Actor:
    if not authorization:
        return Actor(
            user_id="anonymous-viewer",
            role="viewer",
            display_name="Guest Viewer",
            permissions=ROLE_PERMISSIONS["viewer"],
            authenticated=False,
        )
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Use Bearer token authentication")
    return verify_token(authorization[7:].strip())


def require_permission(permission: str):
    def dependency(actor: Actor = Depends(get_optional_actor)) -> Actor:
        if not actor.authenticated:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required for this action. Sign in via Settings or the Approval bar.",
            )
        if permission not in actor.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.role}' lacks required permission '{permission}'.",
            )
        return actor

    return dependency
