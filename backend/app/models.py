"""Data shapes shared by the scanners, the verdict logic and the API.

The field list follows blueprint section 7: findings carry scanner, rule,
severity, file, line, masked_snippet and fingerprint. A finding never holds a
raw secret; ``masked_snippet`` is redacted before it is created.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Lower number sorts first, so "worst first" is a plain sort.
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class Verdict(str, Enum):
    DO_NOT_SHIP = "Do not ship"
    REVIEW = "Review before shipping"
    NO_KNOWN_ISSUES = "No known issues found"
    INCOMPLETE = "Scan incomplete"


class ScannerName(str, Enum):
    SECRETS = "secrets"
    PACKAGES = "packages"
    VULNERABILITIES = "vulnerabilities"
    RISKY_CODE = "risky_code"


class ScannerState(str, Enum):
    OK = "ok"
    FAILED = "failed"
    NOT_RUN = "not_run"


@dataclass(frozen=True)
class Finding:
    scanner: ScannerName
    rule: str
    severity: Severity
    file: str
    line: int
    masked_snippet: str
    fingerprint: str

    def as_dict(self) -> dict[str, object]:
        return {
            "scanner": self.scanner.value,
            "rule": self.rule,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "masked_snippet": self.masked_snippet,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanResult:
    """Everything one scan produced, before it is written to the database."""

    source: str
    findings: list[Finding] = field(default_factory=list)
    scanner_states: dict[str, ScannerState] = field(default_factory=dict)
    skipped_files: int = 0
    notes: list[str] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda item: (SEVERITY_RANK[item.severity], item.file, item.line, item.rule),
        )


def make_fingerprint(scanner: ScannerName, rule: str, file: str, stable_token: str) -> str:
    """Short, stable identifier for a finding.

    ``stable_token`` must not contain the secret value. It is normally the
    variable or key name, so the fingerprint survives a line moving.
    """
    material = f"{scanner.value}|{rule}|{file}|{stable_token}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
