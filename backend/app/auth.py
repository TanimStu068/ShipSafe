"""Password login with in-memory sessions and a per-address failure limit.

Design choices:
- The password is compared with ``hmac.compare_digest`` so the comparison time
  does not leak the password length or prefix.
- Session tokens are random values kept in server memory. A restart logs every
  client out, which is the safe default for a single-process lab deployment.
- Failed logins are counted per client address inside a sliding window, because
  the Load Balancer URL is public (blueprint section 8).
"""

from __future__ import annotations

import hmac
import secrets
import time
from collections import OrderedDict

from fastapi import HTTPException, Request, Response, status

from .config import (
    LOGIN_MAX_FAILURES,
    LOGIN_WINDOW_SECONDS,
    MAX_ACTIVE_SESSIONS,
    MAX_TRACKED_CLIENTS,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    Settings,
)


class SessionStore:
    """Keeps active session tokens with their expiry time."""

    def __init__(self, max_sessions: int = MAX_ACTIVE_SESSIONS) -> None:
        self._max_sessions = max_sessions
        self._sessions: OrderedDict[str, float] = OrderedDict()

    def create(self, now: float | None = None) -> str:
        now = time.monotonic() if now is None else now
        self._drop_expired(now)
        while len(self._sessions) >= self._max_sessions:
            self._sessions.popitem(last=False)
        token = secrets.token_urlsafe(32)
        self._sessions[token] = now + SESSION_MAX_AGE_SECONDS
        return token

    def is_valid(self, token: str | None, now: float | None = None) -> bool:
        if not token:
            return False
        now = time.monotonic() if now is None else now
        expiry = self._sessions.get(token)
        if expiry is None:
            return False
        if expiry <= now:
            del self._sessions[token]
            return False
        return True

    def discard(self, token: str | None) -> None:
        if token:
            self._sessions.pop(token, None)

    def clear(self) -> None:
        self._sessions.clear()

    def _drop_expired(self, now: float) -> None:
        expired = [token for token, expiry in self._sessions.items() if expiry <= now]
        for token in expired:
            del self._sessions[token]


class LoginRateLimiter:
    """Sliding-window counter of failed logins per client address."""

    def __init__(
        self,
        max_failures: int = LOGIN_MAX_FAILURES,
        window_seconds: int = LOGIN_WINDOW_SECONDS,
        max_clients: int = MAX_TRACKED_CLIENTS,
    ) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._max_clients = max_clients
        self._failures: dict[str, list[float]] = {}

    def is_blocked(self, client: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        recent = self._recent(client, now)
        return len(recent) >= self._max_failures

    def record_failure(self, client: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self._drop_idle(now)
        self._failures[client] = self._recent(client, now) + [now]
        # A client that keeps failing must not push out a client that is being
        # brute-forced, and the table must not grow without limit when an
        # attacker rotates source addresses.
        while len(self._failures) > self._max_clients:
            self._failures.pop(next(iter(self._failures)))

    def clear(self, client: str) -> None:
        self._failures.pop(client, None)

    def reset(self) -> None:
        self._failures.clear()

    def _recent(self, client: str, now: float) -> list[float]:
        recorded = self._failures.get(client, [])
        cutoff = now - self._window_seconds
        return [stamp for stamp in recorded if stamp > cutoff]

    def _drop_idle(self, now: float) -> None:
        """Forget clients whose whole window has passed."""
        cutoff = now - self._window_seconds
        for client in [name for name, stamps in self._failures.items() if all(s <= cutoff for s in stamps)]:
            del self._failures[client]


def client_address(request: Request) -> str:
    """Return the address used for rate limiting.

    Only ``request.client`` is trusted. A forwarded header is not used, because
    anyone can send one; that limitation is recorded in the field report.
    """
    if request.client is None:
        return "unknown"
    return request.client.host


def password_matches(candidate: str, expected: str) -> bool:
    """Constant-time comparison of a submitted password."""
    if not expected:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def set_session_cookie(response: Response, token: str) -> None:
    # ``secure`` stays off because the lab Load Balancer URL is plain HTTP;
    # the cookie is HttpOnly and SameSite=Lax so scripts cannot read it.
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=False,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def require_login(request: Request, settings: Settings, store: SessionStore) -> str:
    """Return the session token for an authenticated request, or raise 401/503."""
    if not settings.login_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Login is not configured. Set APP_PASSWORD.",
        )
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not store.is_valid(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not logged in.",
        )
    return token or ""
