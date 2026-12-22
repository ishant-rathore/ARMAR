"""Demo authentication routes for scoped RBAC (PRD §5 / §16 IAM-01)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..auth import Actor, DEMO_USERS, authenticate_demo_user, get_optional_actor
from ..database import get_db
from ..schemas import LoginRequest
from ..services.audit_service import record_audit

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> dict:
    """Authenticate a local demo role and return an HMAC-signed Bearer token."""
    result = authenticate_demo_user(payload.username.strip().lower(), payload.passcode)
    if result is None:
        record_audit(
            db,
            actor_id=payload.username.strip().lower()[:64],
            actor_role="anonymous",
            event_type="auth_login_failed",
            outcome="denied",
            details={"reason": "invalid demo credentials"},
            commit=True,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid demo username or passcode")
    token, actor, exp = result
    record_audit(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        event_type="auth_login_succeeded",
        outcome="authenticated",
        details={"expires_at_epoch": exp},
        commit=True,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "user": {
            "user_id": actor.user_id,
            "role": actor.role,
            "display_name": actor.display_name,
            "permissions": actor.permissions,
        },
    }


@router.get("/me")
def me(actor: Actor = Depends(get_optional_actor)) -> dict:
    return {
        "authenticated": actor.authenticated,
        "user_id": actor.user_id,
        "role": actor.role,
        "display_name": actor.display_name,
        "permissions": actor.permissions,
    }


@router.get("/demo-roles")
def demo_roles() -> dict:
    """List available synthetic demo roles for evaluation (not production auth)."""
    return {
        "warning": "Local hackathon demo identities only. Not for production deployment.",
        "roles": [
            {"username": name, "role": info["role"], "display_name": info["display_name"], "hint_passcode": info["passcode"]}
            for name, info in DEMO_USERS.items()
        ],
    }
