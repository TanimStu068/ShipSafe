"""A last masking pass over a finished report.

Every scanner masks the values it finds, and this module masks the whole report
again before anything is printed, written to a file or exported as HTML. A
snippet produced by one scanner can quote a line that another scanner's rule
recognised as a secret, so the pass collects every secret value in the scanned
tree and redacts it from every string in the report.

The values themselves are never stored: they live only in this function's local
set for the length of one call.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .masking import redact
from .scanners.private_keys import key_secrets
from .scanners.secrets import secret_candidates_in_line


def secret_values(files: Iterable[tuple[str, str]]) -> set[str]:
    """Every value ShipSafe's secrets rules recognise in ``(path, text)`` pairs."""
    values: set[str] = set()
    for path, text in files:
        # A private key block spans lines, so it is read from the whole text.
        values.update(key_secrets(text))
        for line in text.splitlines():
            for candidate in secret_candidates_in_line(line, path):
                if candidate.secret:
                    values.add(candidate.secret)
    return values


def redact_report(value: Any, secrets: Iterable[str]) -> Any:
    """Return ``value`` with every secret replaced by the redaction marker.

    Strings, lists and dictionaries are walked; every other value is returned
    unchanged, so numbers, booleans and ``None`` keep their type.
    """
    known = {secret for secret in secrets if secret}
    if not known:
        return value
    if isinstance(value, str):
        return redact(value, known)
    if isinstance(value, list):
        return [redact_report(item, known) for item in value]
    if isinstance(value, dict):
        return {key: redact_report(item, known) for key, item in value.items()}
    return value
