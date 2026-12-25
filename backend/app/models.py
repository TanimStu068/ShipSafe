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
    # What the finding is about, when "the file" is not enough to identify it.
    # For a package or advisory finding this is the dependency name, so a
    # comparison can tell "the dependency was removed" from "the dependency
    # was not looked up". Empty for findings that are about a whole file.
    subject: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "scanner": self.scanner.value,
            "rule": self.rule,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "masked_snippet": self.masked_snippet,
            "fingerprint": self.fingerprint,
            "subject": self.subject,
        }


@dataclass
class ScannerCoverage:
    """What one scanner actually examined, so a comparison can be honest.

    A finding that disappears between two scans is only "fixed" when the new
    scan really looked where the finding was. This records where each scanner
    looked, so a disappearance caused by a skipped file, an unparsed file or a
    lookup that did not happen is never reported as a fix.
    """

    # Files this scanner read completely.
    checked_files: set[str] = field(default_factory=set)
    # Files present in the scan that this scanner did not read completely.
    unchecked_files: set[str] = field(default_factory=set)
    # "file\x1fname" for every subject the scanner found in a manifest.
    known_subjects: set[str] = field(default_factory=set)
    # "file\x1fname" for every subject the scanner actually looked up.
    checked_subjects: set[str] = field(default_factory=set)

    def as_dict(self) -> dict[str, list[str]]:
        return {
            "checked_files": sorted(self.checked_files),
            "unchecked_files": sorted(self.unchecked_files),
            "known_subjects": sorted(self.known_subjects),
            "checked_subjects": sorted(self.checked_subjects),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> ScannerCoverage:
        def values(key: str) -> set[str]:
            raw = data.get(key)
            if not isinstance(raw, list):
                return set()
            return {item for item in raw if isinstance(item, str)}

        return cls(
            checked_files=values("checked_files"),
            unchecked_files=values("unchecked_files"),
            known_subjects=values("known_subjects"),
            checked_subjects=values("checked_subjects"),
        )


def subject_key(file: str, subject: str) -> str:
    """The key used in ``known_subjects`` and ``checked_subjects``."""
    return f"{file}\x1f{subject}"


@dataclass
class ScanCoverage:
    """Everything a comparison needs to know about what a scan looked at."""

    # Every path the intake produced.
    tree_paths: set[str] = field(default_factory=set)
    # Paths the intake refused, by name, so "skipped" is not read as "deleted".
    skipped_paths: set[str] = field(default_factory=set)
    # Paths that are not text - images, archives, compiled output - so no
    # scanner could read them. They do not make a scan incomplete, but a
    # finding that disappears because its file became one of these is not fixed.
    unreadable_paths: set[str] = field(default_factory=set)
    scanners: dict[str, ScannerCoverage] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "tree_paths": sorted(self.tree_paths),
            "skipped_paths": sorted(self.skipped_paths),
            "unreadable_paths": sorted(self.unreadable_paths),
            "scanners": {
                name: coverage.as_dict() for name, coverage in sorted(self.scanners.items())
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> ScanCoverage:
        def names(key: str) -> set[str]:
            raw = data.get(key)
            if not isinstance(raw, list):
                return set()
            return {item for item in raw if isinstance(item, str)}

        raw_scanners = data.get("scanners")
        return cls(
            tree_paths=names("tree_paths"),
            skipped_paths=names("skipped_paths"),
            unreadable_paths=names("unreadable_paths"),
            scanners={
                name: ScannerCoverage.from_dict(value)
                for name, value in raw_scanners.items()
                if isinstance(value, dict)
            }
            if isinstance(raw_scanners, dict)
            else {},
        )


@dataclass
class ScanResult:
    """Everything one scan produced, before it is written to the database."""

    source: str
    findings: list[Finding] = field(default_factory=list)
    scanner_states: dict[str, ScannerState] = field(default_factory=dict)
    # ShipSafe's own one-line reason for each scanner that did not finish, so
    # the report can say why instead of only "Failed". Never text from the
    # scanned project.
    scanner_failures: dict[str, str] = field(default_factory=dict)
    skipped_files: int = 0
    notes: list[str] = field(default_factory=list)
    coverage: ScanCoverage = field(default_factory=ScanCoverage)
    # What each scanner really read, kept even when that scanner as a whole did
    # not finish. ``coverage`` is cleared for a scanner that did not finish, so
    # a stored comparison never counts such a finding as fixed. This copy is not
    # stored and is read only when a fix asks "did the rescan read the place
    # this one finding is in?", which a whole-scan failure elsewhere cannot
    # answer.
    read_coverage: dict[str, ScannerCoverage] = field(default_factory=dict)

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
