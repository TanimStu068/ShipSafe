"""Verdict rules from blueprint section 4.

| Verdict                | Rule                                                  |
|------------------------|-------------------------------------------------------|
| Do not ship            | Any critical or high finding                          |
| Review before shipping | Only medium or low findings                           |
| No known issues found  | All scanners finished with no findings                |
| Scan incomplete        | A scanner failed or files were skipped, no high finding|

The blueprint leaves one case open: a scan that has medium findings *and* a
scanner that did not finish. ShipSafe answers "Scan incomplete", because the
report must not imply the code was fully reviewed when part of it was not.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .models import Finding, ScannerState, Severity, Verdict

BLOCKING_SEVERITIES = frozenset({Severity.CRITICAL, Severity.HIGH})


def has_blocking_finding(findings: Iterable[Finding]) -> bool:
    return any(finding.severity in BLOCKING_SEVERITIES for finding in findings)


def is_incomplete(
    scanner_states: Mapping[str, ScannerState], skipped_files: int = 0
) -> bool:
    """True when a scanner did not finish or files were skipped."""
    if skipped_files > 0:
        return True
    if not scanner_states:
        return True
    return any(state is not ScannerState.OK for state in scanner_states.values())


def compute_verdict(
    findings: Iterable[Finding],
    scanner_states: Mapping[str, ScannerState],
    skipped_files: int = 0,
) -> Verdict:
    findings = list(findings)
    if has_blocking_finding(findings):
        return Verdict.DO_NOT_SHIP
    if is_incomplete(scanner_states, skipped_files):
        return Verdict.INCOMPLETE
    if findings:
        return Verdict.REVIEW
    return Verdict.NO_KNOWN_ISSUES
