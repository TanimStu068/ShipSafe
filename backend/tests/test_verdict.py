"""Tests for the verdict rules and for every verdict value (blueprint section 4)."""

from __future__ import annotations

import pytest

from app.models import Finding, ScannerName, ScannerState, Severity, Verdict, make_fingerprint
from app.verdict import compute_verdict, has_blocking_finding, is_incomplete

ALL_OK = {
    ScannerName.SECRETS.value: ScannerState.OK,
    ScannerName.PACKAGES.value: ScannerState.OK,
    ScannerName.VULNERABILITIES.value: ScannerState.OK,
    ScannerName.RISKY_CODE.value: ScannerState.OK,
}


def finding(severity: Severity, rule: str = "rule") -> Finding:
    return Finding(
        scanner=ScannerName.SECRETS,
        rule=rule,
        severity=severity,
        file="app.py",
        line=1,
        masked_snippet="x = [REDACTED]",
        fingerprint=make_fingerprint(ScannerName.SECRETS, rule, "app.py", "token"),
    )


# --- Do not ship -----------------------------------------------------------


@pytest.mark.parametrize("severity", [Severity.CRITICAL, Severity.HIGH])
def test_any_critical_or_high_finding_blocks(severity: Severity) -> None:
    assert compute_verdict([finding(severity)], ALL_OK) is Verdict.DO_NOT_SHIP


def test_high_finding_wins_even_when_a_scanner_failed() -> None:
    states = dict(ALL_OK)
    states[ScannerName.PACKAGES.value] = ScannerState.FAILED
    assert compute_verdict([finding(Severity.HIGH)], states) is Verdict.DO_NOT_SHIP


def test_high_finding_wins_even_when_files_were_skipped() -> None:
    assert (
        compute_verdict([finding(Severity.HIGH)], ALL_OK, skipped_files=3)
        is Verdict.DO_NOT_SHIP
    )


def test_high_finding_wins_over_low_findings() -> None:
    findings = [finding(Severity.LOW, "a"), finding(Severity.HIGH, "b")]
    assert compute_verdict(findings, ALL_OK) is Verdict.DO_NOT_SHIP


# --- Review before shipping ------------------------------------------------


@pytest.mark.parametrize("severity", [Severity.MEDIUM, Severity.LOW])
def test_only_medium_or_low_findings_need_review(severity: Severity) -> None:
    assert compute_verdict([finding(severity)], ALL_OK) is Verdict.REVIEW


def test_mixed_medium_and_low_is_review() -> None:
    findings = [finding(Severity.MEDIUM, "a"), finding(Severity.LOW, "b")]
    assert compute_verdict(findings, ALL_OK) is Verdict.REVIEW


# --- No known issues found -------------------------------------------------


def test_all_scanners_finished_with_no_findings_is_clean() -> None:
    assert compute_verdict([], ALL_OK) is Verdict.NO_KNOWN_ISSUES


# --- Scan incomplete -------------------------------------------------------


@pytest.mark.parametrize("state", [ScannerState.FAILED, ScannerState.NOT_RUN])
def test_a_scanner_that_did_not_finish_is_incomplete(state: ScannerState) -> None:
    states = dict(ALL_OK)
    states[ScannerName.PACKAGES.value] = state
    assert compute_verdict([], states) is Verdict.INCOMPLETE


def test_skipped_files_make_the_scan_incomplete() -> None:
    assert compute_verdict([], ALL_OK, skipped_files=1) is Verdict.INCOMPLETE


def test_no_scanner_states_at_all_is_incomplete() -> None:
    assert compute_verdict([], {}) is Verdict.INCOMPLETE


def test_incomplete_wins_over_review_when_only_low_findings_exist() -> None:
    states = dict(ALL_OK)
    states[ScannerName.RISKY_CODE.value] = ScannerState.FAILED
    assert compute_verdict([finding(Severity.LOW)], states) is Verdict.INCOMPLETE


def test_a_failed_scanner_never_produces_a_clean_verdict() -> None:
    for state in (ScannerState.FAILED, ScannerState.NOT_RUN):
        states = dict(ALL_OK)
        states[ScannerName.VULNERABILITIES.value] = state
        assert compute_verdict([], states) is not Verdict.NO_KNOWN_ISSUES


# --- Every verdict is reachable, and the wording is fixed ------------------


def test_all_four_verdicts_are_reachable() -> None:
    states = dict(ALL_OK)
    states[ScannerName.PACKAGES.value] = ScannerState.FAILED
    reached = {
        compute_verdict([finding(Severity.HIGH)], ALL_OK),
        compute_verdict([finding(Severity.LOW)], ALL_OK),
        compute_verdict([], ALL_OK),
        compute_verdict([], states),
    }
    assert reached == set(Verdict)


def test_verdict_wording_never_says_safe_or_secure() -> None:
    for verdict in Verdict:
        lowered = verdict.value.lower()
        assert "safe" not in lowered
        assert "secure" not in lowered


# --- Helpers ---------------------------------------------------------------


def test_has_blocking_finding_ignores_medium_and_low() -> None:
    assert has_blocking_finding([finding(Severity.MEDIUM)]) is False
    assert has_blocking_finding([finding(Severity.CRITICAL)]) is True
    assert has_blocking_finding([]) is False


def test_is_incomplete_requires_every_scanner_to_be_ok() -> None:
    assert is_incomplete(ALL_OK) is False
    assert is_incomplete({}) is True
    assert is_incomplete(ALL_OK, skipped_files=0) is False
    assert is_incomplete(ALL_OK, skipped_files=2) is True


def test_findings_are_sorted_worst_first() -> None:
    from app.models import ScanResult

    result = ScanResult(
        source="test",
        findings=[
            finding(Severity.LOW, "low"),
            finding(Severity.CRITICAL, "critical"),
            finding(Severity.MEDIUM, "medium"),
            finding(Severity.HIGH, "high"),
        ],
        scanner_states=ALL_OK,
    )
    assert [item.severity for item in result.sorted_findings()] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
    ]


def test_fingerprint_is_stable_and_hides_the_value() -> None:
    first = make_fingerprint(ScannerName.SECRETS, "hardcoded-secret", "a.py", "db_password")
    second = make_fingerprint(ScannerName.SECRETS, "hardcoded-secret", "a.py", "db_password")
    other = make_fingerprint(ScannerName.SECRETS, "hardcoded-secret", "b.py", "db_password")
    assert first == second
    assert first != other
    assert "db_password" not in first
