"""Redaction helpers.

Blueprint section 8: secrets are masked in the database, logs, API and screen.
The masked form keeps the surrounding code so a reader can find the line, and
removes the value itself. No hash or length of the value is kept, so the mask
cannot be used to guess a weak secret.
"""

from __future__ import annotations

from collections.abc import Iterable

REDACTED = "[REDACTED]"
MAX_SNIPPET_CHARS = 200


def redact(text: str, secrets: Iterable[str]) -> str:
    """Replace every secret in ``text`` with the redaction marker."""
    result = text
    # Longest first, so a secret that contains another one is masked whole.
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        result = result.replace(secret, REDACTED)
    return result


def mask_snippet(line: str, secrets: Iterable[str]) -> str:
    """Redact a source line and trim it to a safe display length."""
    masked = redact(line.strip(), secrets)
    if len(masked) > MAX_SNIPPET_CHARS:
        masked = masked[: MAX_SNIPPET_CHARS - 1] + "…"
    return masked


def contains_any(text: str, secrets: Iterable[str]) -> bool:
    """True when any of the secrets still appears in ``text``."""
    return any(secret and secret in text for secret in secrets)
