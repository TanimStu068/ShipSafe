"""Tests for the self-contained HTML report and the report-wide masking pass.

The HTML file must open on its own, escape every scanned value, and state the
date, the checks that ran, the checks that did not run, and the limits of the
scan.
"""

from __future__ import annotations

import html as html_module
import json
from datetime import datetime, timezone

from app.cli import build_report, scan_folder
from app.models import Finding, ScannerName, ScannerState, Severity, Verdict
from app.report_html import (
    LIMITATIONS,
    checks_run,
    checks_skipped,
    render_html_report,
    verdict_kind,
)
from app.sanitize import redact_report, secret_values

FAKE_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"
MOMENT = datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc)


def finding(
    severity: Severity = Severity.HIGH,
    rule: str = "aws-access-key-id",
    snippet: str = 'AWS_KEY = "[REDACTED]"',
) -> Finding:
    return Finding(
        scanner=ScannerName.SECRETS,
        rule=rule,
        severity=severity,
        file="app/config.py",
        line=1,
        masked_snippet=snippet,
        fingerprint="fp-1",
        subject="",
    )


def report(**overrides) -> dict:
    base = build_report(
        source="folder:x",
        findings=[finding()],
        scanner_states={scanner.value: ScannerState.OK for scanner in ScannerName},
        skipped_files=0,
        notes=[],
        verdict=Verdict.DO_NOT_SHIP,
        exit_code=1,
    )
    base.update(overrides)
    return base


# --- The masking pass -------------------------------------------------------


def test_secret_values_are_collected_from_the_tree() -> None:
    values = secret_values([("config.py", f'AWS_KEY = "{FAKE_KEY}"\n')])
    assert FAKE_KEY in values


def test_redact_report_masks_a_secret_in_any_string() -> None:
    masked = redact_report({"note": f"see {FAKE_KEY}", "n": 3}, [FAKE_KEY])
    assert FAKE_KEY not in json.dumps(masked)
    assert masked["n"] == 3


def test_redact_report_walks_lists_and_leaves_other_types_alone() -> None:
    masked = redact_report([FAKE_KEY, True, None], [FAKE_KEY])
    assert masked == ["[REDACTED]", True, None]


def test_redact_report_without_secrets_returns_the_report_unchanged() -> None:
    original = {"a": "b"}
    assert redact_report(original, []) == original


# --- The HTML document ------------------------------------------------------


def test_the_report_is_one_document_with_no_external_asset() -> None:
    html = render_html_report(report(), MOMENT)
    assert html.startswith("<!DOCTYPE html>")
    assert "<script" not in html
    assert "http://" not in html and "https://" not in html
    assert "<style>" in html


def test_the_report_states_the_date() -> None:
    assert "2026-01-02 03:04 UTC" in render_html_report(report(), MOMENT)


def test_the_report_states_the_checks_that_ran() -> None:
    html = render_html_report(report(), MOMENT)
    for label in ("Secrets", "Packages", "Known vulnerabilities", "Risky code"):
        assert label in html


def test_the_report_states_the_checks_that_did_not_run() -> None:
    states = {scanner.value: ScannerState.OK for scanner in ScannerName}
    states["risky_code"] = ScannerState.FAILED
    states["packages"] = ScannerState.NOT_RUN
    html = render_html_report(report(scanner_states=states, skipped_files=2), MOMENT)
    assert "Risky code: Did not finish" in html
    assert "Packages: Not run" in html
    assert "2 file(s) were not read" in html


def test_the_report_states_its_limitations() -> None:
    html = render_html_report(report(), MOMENT)
    assert "Limitations" in html
    for limitation in LIMITATIONS:
        assert html_module.escape(limitation) in html


def test_a_finding_line_is_shown_as_text_not_as_markup() -> None:
    hostile = '<img src=x onerror="alert(1)">'
    html = render_html_report(
        report(findings=[{**finding().as_dict(), "masked_snippet": hostile}]), MOMENT
    )
    assert "<img" not in html
    assert "&lt;img" in html


def test_a_hostile_path_and_rule_are_escaped() -> None:
    item = finding().as_dict()
    item["file"] = "<b>config.py</b>"
    item["rule"] = "</td><script>"
    html = render_html_report(report(findings=[item]), MOMENT)
    assert "<b>" not in html
    assert "<script>" not in html


def test_the_verdict_kind_is_stable_for_every_verdict() -> None:
    assert verdict_kind("Do not ship") == "block"
    assert verdict_kind("Review before shipping") == "review"
    assert verdict_kind("No known issues found") == "none"
    assert verdict_kind("Scan incomplete") == "incomplete"
    assert verdict_kind("something else") == "incomplete"


def test_checks_run_and_skipped_are_read_from_the_report() -> None:
    states = {scanner.value: ScannerState.OK for scanner in ScannerName}
    states["risky_code"] = ScannerState.FAILED
    data = report(scanner_states=states)
    assert "Risky code" not in checks_run(data)
    assert checks_skipped(data) == ["Risky code: Did not finish"]


def test_an_empty_report_says_nothing_was_reported() -> None:
    html = render_html_report(report(findings=[], counts={}), MOMENT)
    assert "No finding was reported" in html


def test_the_history_section_is_shown_only_when_history_was_scanned() -> None:
    assert "<h2>Git history</h2>" not in render_html_report(report(), MOMENT)
    html = render_html_report(
        report(
            history={
                "scanned": True,
                "complete": False,
                "commits_scanned": 3,
                "notes": ["A limit stopped the walk."],
                "findings": [],
            }
        ),
        MOMENT,
    )
    assert "<h2>Git history</h2>" in html
    assert "not complete" in html
    assert "A limit stopped the walk." in html


def test_a_finding_keeps_its_severity_rule_and_location_together() -> None:
    """Findings are stacked cards, so a narrow screen never squeezes a column.

    A table looked fine at desktop width and collapsed to one letter per line
    at 360 px. Each card therefore carries its own labels.
    """
    html = render_html_report(report(), MOMENT)
    assert "<table" not in html
    assert '<ul class="findings">' in html
    for label in ("Location", "aws-access-key-id", "app/config.py:1"):
        assert label in html


def test_a_history_finding_keeps_its_commit_and_location() -> None:
    item = {
        "severity": "high",
        "rule": "aws-access-key-id",
        "commit_short": "abc1234",
        "file": "app/config.py",
        "line": 2,
        "masked_snippet": 'AWS_KEY = "[REDACTED]"',
    }
    html = render_html_report(
        report(history={"scanned": True, "complete": True, "commits_scanned": 1,
                        "notes": [], "findings": [item]}),
        MOMENT,
    )
    assert "<table" not in html
    for label in ("Commit", "abc1234", "Location", "app/config.py:2"):
        assert label in html


# --- The command path -------------------------------------------------------


def test_a_scanned_report_never_carries_a_raw_secret(tmp_path) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    data, _ = scan_folder(str(tmp_path))
    assert FAKE_KEY not in json.dumps(data)
    assert FAKE_KEY not in render_html_report(data, MOMENT)
