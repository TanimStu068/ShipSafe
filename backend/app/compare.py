"""Compare two scans: what was fixed, what remains, and what is new.

Blueprint sections 2 and 4. The hard rule is the last line of the prompt:

    A finding that disappears because a file was skipped or a scanner failed
    must not count as fixed.

So a finding only counts as **fixed** when the new scan actually looked where
the finding was. Everything else that disappeared is reported separately as
**not confirmed fixed**, with the reason, so the reader is never told a problem
is gone when ShipSafe simply did not look.

Findings are matched by fingerprint, which is built without the line number, so
a finding survives its line moving. Fingerprints are compared as a multiset, so
two identical lines in one file are two findings and fixing one of them is not
reported as fixing both.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .models import ScanCoverage, ScannerCoverage, subject_key

FIXED = "fixed"
REMAINING = "remaining"
NEW = "new"
UNCONFIRMED = "not_confirmed_fixed"

REASON_SCANNER_FAILED = "scanner_failed"
REASON_FILE_SKIPPED = "file_skipped"
REASON_FILE_NOT_TEXT = "file_not_text"
REASON_FILE_NOT_CHECKED = "file_not_checked"
REASON_LOOKUP_NOT_DONE = "lookup_not_done"
REASON_MANIFEST_NOT_READ = "manifest_not_read"
REASON_NO_COVERAGE = "no_coverage"

REASON_TEXT = {
    REASON_SCANNER_FAILED: "The scanner did not finish in the new scan.",
    REASON_FILE_SKIPPED: "The file was skipped by the new scan.",
    REASON_FILE_NOT_TEXT: "The file is no longer text in the new scan, so no scanner could read it.",
    REASON_FILE_NOT_CHECKED: "The file was not checked completely in the new scan.",
    REASON_LOOKUP_NOT_DONE: "The dependency was not looked up in the new scan.",
    REASON_MANIFEST_NOT_READ: "The manifest could not be read completely in the new scan.",
    REASON_NO_COVERAGE: "The new scan has no record of what it checked.",
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class ComparedFinding:
    """One finding in the comparison, with the place it was found."""

    fingerprint: str
    scanner: str
    rule: str
    severity: str
    file: str
    line: int
    subject: str = ""
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "scanner": self.scanner,
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
        }
        if self.subject:
            data["subject"] = self.subject
        if self.reason:
            data["reason"] = self.reason
            data["reason_text"] = REASON_TEXT.get(self.reason, self.reason)
        return data


@dataclass
class Comparison:
    old_scan_id: str
    new_scan_id: str
    fixed: list[ComparedFinding] = field(default_factory=list)
    remaining: list[ComparedFinding] = field(default_factory=list)
    new: list[ComparedFinding] = field(default_factory=list)
    unconfirmed: list[ComparedFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    old_verdict: str = ""
    new_verdict: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "old_scan_id": self.old_scan_id,
            "new_scan_id": self.new_scan_id,
            "old_verdict": self.old_verdict,
            "new_verdict": self.new_verdict,
            "fixed": [item.as_dict() for item in self.fixed],
            "remaining": [item.as_dict() for item in self.remaining],
            "new": [item.as_dict() for item in self.new],
            "not_confirmed_fixed": [item.as_dict() for item in self.unconfirmed],
            "counts": {
                "fixed": len(self.fixed),
                "remaining": len(self.remaining),
                "new": len(self.new),
                "not_confirmed_fixed": len(self.unconfirmed),
            },
            "notes": list(self.notes),
        }


def _coverage_of(scan: dict[str, Any]) -> ScanCoverage | None:
    raw = scan.get("coverage")
    if not isinstance(raw, dict):
        return None
    return ScanCoverage.from_dict(raw)


def _scanner_coverage(coverage: ScanCoverage | None, scanner: str) -> ScannerCoverage | None:
    if coverage is None:
        return None
    return coverage.scanners.get(scanner)


def _states(scan: dict[str, Any]) -> dict[str, str]:
    raw = scan.get("scanner_states")
    return raw if isinstance(raw, dict) else {}


def _subject_based(scanner: str) -> bool:
    """True for the two scanners whose findings are about a named dependency."""
    return scanner in {"packages", "vulnerabilities"}


def _why_not_confirmed(
    finding: dict[str, Any], new_scan: dict[str, Any], coverage: ScanCoverage | None
) -> str | None:
    """Why the new scan cannot confirm this finding is gone, or None.

    Returns None when the new scan really did look in the right place, which is
    the only case in which a disappeared finding may be called fixed.
    """
    scanner = str(finding.get("scanner", ""))
    file = str(finding.get("file", ""))
    subject = str(finding.get("subject", ""))

    if _states(new_scan).get(scanner) != "ok":
        return REASON_SCANNER_FAILED

    if coverage is None:
        return REASON_NO_COVERAGE

    # The intake refused this path, so nothing in it was read.
    if file in coverage.skipped_paths:
        return REASON_FILE_SKIPPED

    # The file is still there but is no longer text, so no scanner read it. A
    # finding that vanished because of that is not fixed.
    if file in coverage.unreadable_paths:
        return REASON_FILE_NOT_TEXT

    scanner_coverage = _scanner_coverage(coverage, scanner)
    if scanner_coverage is None:
        return REASON_NO_COVERAGE

    if file not in coverage.tree_paths:
        # The file is not in the new scan at all and was not skipped, so it was
        # removed. That is a real fix.
        return None

    if _subject_based(scanner):
        key = subject_key(file, subject)
        if file in scanner_coverage.unchecked_files:
            return REASON_MANIFEST_NOT_READ
        if key in scanner_coverage.checked_subjects:
            # The dependency was looked up and the finding is not there any more.
            return None
        if key in scanner_coverage.known_subjects:
            # Still in the manifest, but not looked up this time.
            return REASON_LOOKUP_NOT_DONE
        # Not in the manifest any more, and the manifest was read.
        return None

    if file in scanner_coverage.unchecked_files:
        return REASON_FILE_NOT_CHECKED
    if file in scanner_coverage.checked_files:
        return None
    # The file is in the scan but this scanner did not look at it.
    return REASON_FILE_NOT_CHECKED


def _as_compared(finding: dict[str, Any], reason: str = "") -> ComparedFinding:
    return ComparedFinding(
        fingerprint=str(finding.get("fingerprint", "")),
        scanner=str(finding.get("scanner", "")),
        rule=str(finding.get("rule", "")),
        severity=str(finding.get("severity", "")),
        file=str(finding.get("file", "")),
        line=int(finding.get("line", 0) or 0),
        subject=str(finding.get("subject", "")),
        reason=reason,
    )


def _sorted(items: list[ComparedFinding]) -> list[ComparedFinding]:
    return sorted(
        items,
        key=lambda item: (
            SEVERITY_RANK.get(item.severity, 4),
            item.file,
            item.line,
            item.rule,
            item.fingerprint,
        ),
    )


def compare_scans(old_scan: dict[str, Any], new_scan: dict[str, Any]) -> Comparison:
    """Compare an older scan with a newer one."""
    result = Comparison(
        old_scan_id=str(old_scan.get("id", "")),
        new_scan_id=str(new_scan.get("id", "")),
        old_verdict=str(old_scan.get("verdict", "")),
        new_verdict=str(new_scan.get("verdict", "")),
    )

    old_findings = [item for item in old_scan.get("findings", []) if isinstance(item, dict)]
    new_findings = [item for item in new_scan.get("findings", []) if isinstance(item, dict)]
    coverage = _coverage_of(new_scan)

    # Match by fingerprint as a multiset, one new finding to one old finding.
    # A fingerprint that appears twice in a file is two findings, so fixing one
    # of them must not be reported as fixing both.
    unmatched_old: dict[str, list[int]] = {}
    for index, finding in enumerate(old_findings):
        unmatched_old.setdefault(str(finding.get("fingerprint", "")), []).append(index)
    matched_old: set[int] = set()

    remaining: list[ComparedFinding] = []
    new_items: list[ComparedFinding] = []
    for finding in new_findings:
        fingerprint = str(finding.get("fingerprint", ""))
        candidates = unmatched_old.get(fingerprint)
        if candidates:
            matched_old.add(candidates.pop(0))
            remaining.append(_as_compared(finding))
        else:
            new_items.append(_as_compared(finding))

    # What disappeared: the old findings nothing in the new scan matched. Each
    # one is fixed only when the new scan really looked where it was.
    for index, finding in enumerate(old_findings):
        if index in matched_old:
            continue
        reason = _why_not_confirmed(finding, new_scan, coverage)
        if reason is None:
            result.fixed.append(_as_compared(finding))
        else:
            result.unconfirmed.append(_as_compared(finding, reason))

    result.fixed = _sorted(result.fixed)
    result.remaining = _sorted(remaining)
    result.new = _sorted(new_items)
    result.unconfirmed = _sorted(result.unconfirmed)

    if result.unconfirmed:
        result.notes.append(
            "Some findings from the earlier scan are not in this one, but the "
            "new scan did not check where they were. They are not counted as fixed."
        )
    if int(new_scan.get("skipped_files", 0) or 0) > 0:
        result.notes.append(
            "The new scan skipped files, so this comparison covers only what it read."
        )
    if any(state != "ok" for state in _states(new_scan).values()):
        result.notes.append(
            "A scanner did not finish in the new scan, so this comparison is not complete."
        )
    return result
