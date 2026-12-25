"""The notice shown before the first Gemini request, and the record of it.

On the free Gemini tier Google may use submitted content to improve its
products and human reviewers may read it. ShipSafe therefore shows a notice
before the first model request and does not send anything until the reader
acknowledges it.

The acknowledgement is held in server memory, per session. A restart asks
again, which is the safe direction: a notice nobody has seen is never assumed.
"""

from __future__ import annotations

import threading

NOTICE = (
    "Before ShipSafe sends anything to Gemini: on the free tier Google may use "
    "the submitted content to improve its products, and human reviewers may "
    "read and annotate it. Do not send private or customer code. ShipSafe sends "
    "only a masked finding, never a whole repository, and secrets are masked "
    "before anything leaves the server."
)

NOTICE_TITLE = "Gemini free tier: Google may use and review what is sent"


class AiConsentStore:
    """Which sessions have acknowledged the notice."""

    def __init__(self, max_sessions: int = 1000) -> None:
        self._max_sessions = max_sessions
        self._lock = threading.Lock()
        self._acknowledged: set[str] = set()

    def has_acknowledged(self, session: str) -> bool:
        with self._lock:
            return session in self._acknowledged

    def acknowledge(self, session: str) -> None:
        with self._lock:
            if session not in self._acknowledged and len(self._acknowledged) >= self._max_sessions:
                self._acknowledged.pop()
            self._acknowledged.add(session)

    def clear(self) -> None:
        with self._lock:
            self._acknowledged.clear()


__all__ = ["NOTICE", "NOTICE_TITLE", "AiConsentStore"]
