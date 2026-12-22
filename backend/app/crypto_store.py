"""Fernet symmetric encryption helper for secrets stored in the backend DB (Module E)."""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings


def _get_fernet() -> Fernet:
    raw = get_settings().armar_auth_secret.encode("utf-8")
    derived = base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
    return Fernet(derived)


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str | None) -> str | None:
    if not ciphertext:
        return None
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def mask_secret(plaintext: str | None) -> str:
    if not plaintext:
        return ""
    if len(plaintext) <= 8:
        return "••••••••"
    return f"{plaintext[:4]}••••{plaintext[-4:]}"
