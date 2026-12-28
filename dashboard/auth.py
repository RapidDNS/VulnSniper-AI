"""Cookie session and password file for the dashboard."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Tuple

SESSION_TTL_SECONDS = 7 * 24 * 3600
COOKIE_NAME = "vs_session"


def load_or_create_password(secret_path: Path) -> str:
    env = os.getenv("DASHBOARD_PASSWORD", "").strip()
    if env:
        return env
    if secret_path.is_file():
        text = secret_path.read_text(encoding="utf-8").strip()
        for line in text.splitlines():
            if line.startswith("password="):
                return line.split("=", 1)[1].strip()
        if text:
            return text.splitlines()[0].strip()
    password = secrets.token_urlsafe(12)
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    secret_path.write_text(f"password={password}\n", encoding="utf-8")
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return password


def session_secret(secret_path: Path, password: str) -> bytes:
    seed = os.getenv("DASHBOARD_SESSION_SECRET", "").strip()
    if seed:
        return hashlib.sha256(seed.encode("utf-8")).digest()
    key_path = secret_path.with_name(".session_key")
    if key_path.is_file():
        return bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
    raw = secrets.token_bytes(32)
    key_path.write_text(raw.hex(), encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return raw


def sign_session(secret: bytes, expires: int) -> str:
    msg = f"reviewer|{expires}".encode("utf-8")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"{expires}.{sig}"


def parse_session(secret: bytes, token: str) -> bool:
    if not token or "." not in token:
        return False
    expires_s, sig = token.split(".", 1)
    try:
        expires = int(expires_s)
    except ValueError:
        return False
    if expires < int(time.time()):
        return False
    expected = hmac.new(secret, f"reviewer|{expires}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


def cookie_header(token: str, secure: bool = False) -> str:
    parts = [
        f"{COOKIE_NAME}={token}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={SESSION_TTL_SECONDS}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_cookie_header(secure: bool = False) -> str:
    parts = [f"{COOKIE_NAME}=", "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def token_from_cookie(header: str) -> str:
    cookie = SimpleCookie()
    try:
        cookie.load(header or "")
    except Exception:
        return ""
    morsel = cookie.get(COOKIE_NAME)
    return morsel.value if morsel else ""


def check_password(expected: str, provided: str) -> bool:
    left = hashlib.sha256(expected.encode("utf-8")).digest()
    right = hashlib.sha256((provided or "").encode("utf-8")).digest()
    return hmac.compare_digest(left, right)


class LoginGate:
    def __init__(self) -> None:
        self._failures: list[float] = []
        self._lock_until = 0.0

    def allow(self) -> Tuple[bool, int]:
        now = time.time()
        if now < self._lock_until:
            return False, int(self._lock_until - now)
        self._failures = [stamp for stamp in self._failures if now - stamp < 300]
        return True, 0

    def fail(self) -> None:
        now = time.time()
        self._failures.append(now)
        if len(self._failures) >= 8:
            self._lock_until = now + 30
            self._failures = []
