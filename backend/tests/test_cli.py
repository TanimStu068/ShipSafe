"""Tests for the ``shipsafe scan <folder>`` command.

The exit codes are the contract with a CI job:

- 0: no critical or high finding, and every check finished
- 1: at least one critical or high finding
- 2: the scan is incomplete
- 3: the command could not be run

The tests use the real scanners and real folders, with recorded registry
responses so nothing touches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.cli import (
    EXIT_HIGH_FINDINGS,
    EXIT_INCOMPLETE,
    EXIT_NO_HIGH_FINDINGS,
    EXIT_USAGE,
    build_report,
    exit_code_for,
    main,
    refused_report,
    scan_folder,
    summary_lines,
)
from app.models import Finding, ScannerName, ScannerState, Severity, Verdict
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from app.scan import run_scanners
from registries_support import RecordingTransport, not_found_route

RISKY_PYTHON = (
    "import subprocess\n"
    "\n"
    "\n"
    "def export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)
CLEAN_PYTHON = "def add(a, b):\n    return a + b\n"
UNPARSEABLE_JS = "function ( {\nconst x = 1;\n"
FAKE_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"


def offline_registries() -> tuple[NpmRegistry, PyPiRegistry, OsvClient]:
    """Registry clients that answer from a routing table, never the network."""
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return (
        NpmRegistry(transport=transport, cache=TimedCache()),
        PyPiRegistry(transport=transport, cache=TimedCache()),
        OsvClient(transport=transport, cache=TimedCache()),
    )


def scan_with_recorded_registries(folder: Path) -> tuple[dict[str, Any], int]:
    """Scan a folder with the command's own code path, offline."""
    npm, pypi, osv = offline_registries()
    return scan_folder(str(folder), npm=npm, pypi=pypi, osv=osv)


def _offline_scanners(tree, npm=None, pypi=None, osv=None):
    """``run_scanners`` with recorded registries, so a test never hits the network.

    The registry arguments are ignored: this stands in for the real function so
    the command's own code path is still exercised.
    """
    offline_npm, offline_pypi, offline_osv = offline_registries()
    return run_scanners(tree, npm=offline_npm, pypi=offline_pypi, osv=offline_osv)


def finding(
    severity: Severity = Severity.HIGH,
    rule: str = "aws-access-key-id",
    file: str = "app/config.py",
) -> Finding:
    return Finding(
        scanner=ScannerName.SECRETS,
        rule=rule,
        severity=severity,
        file=file,
        line=1,
        masked_snippet="AWS_KEY = \"[REDACTED]\"",
        fingerprint="fp-1",
        subject="",
    )


ALL_OK = {
    scanner.value: ScannerState.OK
    for scanner in ScannerName
}


# --- The exit codes ---------------------------------------------------------


def test_no_high_finding_and_every_check_finished_is_zero() -> None:
    assert exit_code_for([], ALL_OK, 0) == EXIT_NO_HIGH_FINDINGS


def test_medium_and_low_findings_alone_are_still_zero() -> None:
    findings = [finding(Severity.MEDIUM), finding(Severity.LOW, rule="b")]
    assert exit_code_for(findings, ALL_OK, 0) == EXIT_NO_HIGH_FINDINGS


def test_a_high_finding_is_one() -> None:
    assert exit_code_for([finding(Severity.HIGH)], ALL_OK, 0) == EXIT_HIGH_FINDINGS


def test_a_critical_finding_is_one() -> None:
    assert exit_code_for([finding(Severity.CRITICAL)], ALL_OK, 0) == EXIT_HIGH_FINDINGS


def test_a_failed_scanner_is_two() -> None:
    states = dict(ALL_OK)
    states[ScannerName.RISKY_CODE.value] = ScannerState.FAILED
    assert exit_code_for([], states, 0) == EXIT_INCOMPLETE


def test_a_skipped_file_is_two() -> None:
    assert exit_code_for([], ALL_OK, 1) == EXIT_INCOMPLETE


def test_no_scanner_states_at_all_is_two() -> None:
    assert exit_code_for([], {}, 0) == EXIT_INCOMPLETE


def test_a_high_finding_outranks_an_incomplete_scan() -> None:
    """A failed scanner must never hide a problem that blocks shipping."""
    states = dict(ALL_OK)
    states[ScannerName.PACKAGES.value] = ScannerState.FAILED
    assert exit_code_for([finding(Severity.HIGH)], states, 1) == EXIT_HIGH_FINDINGS


def test_the_usage_code_is_not_the_incomplete_code() -> None:
    assert EXIT_USAGE != EXIT_INCOMPLETE


# --- The report -------------------------------------------------------------


def test_the_report_holds_the_verdict_and_the_exit_code() -> None:
    report = build_report(
        source="folder:x",
        findings=[],
        scanner_states=ALL_OK,
        skipped_files=0,
        notes=[],
        verdict=Verdict.NO_KNOWN_ISSUES,
        exit_code=EXIT_NO_HIGH_FINDINGS,
    )
    assert report["verdict"] == "No known issues found"
    assert report["exit_code"] == EXIT_NO_HIGH_FINDINGS
    assert report["findings"] == []
    assert report["counts"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}


def test_the_report_lists_findings_worst_first() -> None:
    findings = [
        finding(Severity.LOW, rule="low-rule", file="a.py"),
        finding(Severity.HIGH, rule="high-rule", file="b.py"),
        finding(Severity.MEDIUM, rule="medium-rule", file="c.py"),
        finding(Severity.CRITICAL, rule="critical-rule", file="d.py"),
    ]
    report = build_report(
        source="folder:x",
        findings=findings,
        scanner_states=ALL_OK,
        skipped_files=0,
        notes=[],
        verdict=Verdict.DO_NOT_SHIP,
        exit_code=EXIT_HIGH_FINDINGS,
    )
    assert [item["severity"] for item in report["findings"]] == [
        "critical",
        "high",
        "medium",
        "low",
    ]
    assert report["counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 1}


def test_every_scanner_appears_in_the_report() -> None:
    report = build_report(
        source="folder:x",
        findings=[],
        scanner_states={ScannerName.SECRETS: ScannerState.OK},
        skipped_files=0,
        notes=[],
        verdict=Verdict.INCOMPLETE,
        exit_code=EXIT_INCOMPLETE,
    )
    assert report["scanner_states"] == {
        "secrets": "ok",
        "packages": "not_run",
        "vulnerabilities": "not_run",
        "risky_code": "not_run",
    }


def test_a_finding_in_the_report_carries_only_the_masked_snippet() -> None:
    report = build_report(
        source="folder:x",
        findings=[finding()],
        scanner_states=ALL_OK,
        skipped_files=0,
        notes=[],
        verdict=Verdict.DO_NOT_SHIP,
        exit_code=EXIT_HIGH_FINDINGS,
    )
    item = report["findings"][0]
    assert item["masked_snippet"] == 'AWS_KEY = "[REDACTED]"'
    assert FAKE_KEY not in json.dumps(report)


def test_a_refused_folder_is_incomplete_and_never_clean() -> None:
    report = refused_report("/nope", "That folder does not exist.")
    assert report["verdict"] == "Scan incomplete"
    assert report["exit_code"] == EXIT_INCOMPLETE
    assert report["findings"] == []
    assert "That folder does not exist." in report["notes"]
    assert all(state == "not_run" for state in report["scanner_states"].values())


# --- Scanning real folders --------------------------------------------------


def test_a_missing_folder_is_refused(tmp_path: Path) -> None:
    report, code = scan_folder(str(tmp_path / "nope"))
    assert code == EXIT_INCOMPLETE
    assert report["verdict"] == "Scan incomplete"


def test_a_file_instead_of_a_folder_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "file.py"
    target.write_text(CLEAN_PYTHON)
    report, code = scan_folder(str(target))
    assert code == EXIT_INCOMPLETE
    assert report["verdict"] == "Scan incomplete"


def test_a_folder_with_a_secret_is_high(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    report, code = scan_with_recorded_registries(tmp_path)
    assert code == EXIT_HIGH_FINDINGS
    assert report["verdict"] == "Do not ship"
    assert any(item["rule"] == "aws-access-key-id" for item in report["findings"])
    assert FAKE_KEY not in json.dumps(report)


def test_a_clean_folder_is_zero(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(CLEAN_PYTHON)
    report, code = scan_with_recorded_registries(tmp_path)
    # The risky-code scanner needs Semgrep; without it the scan is incomplete,
    # never clean.
    states = report["scanner_states"]
    if states["risky_code"] == "ok":
        assert code == EXIT_NO_HIGH_FINDINGS
        assert report["verdict"] == "No known issues found"
    else:
        assert code == EXIT_INCOMPLETE
        assert report["verdict"] == "Scan incomplete"
    assert report["findings"] == []


def test_an_unparseable_file_is_incomplete(tmp_path: Path) -> None:
    (tmp_path / "bad.js").write_text(UNPARSEABLE_JS)
    report, code = scan_with_recorded_registries(tmp_path)
    assert code == EXIT_INCOMPLETE
    assert report["verdict"] == "Scan incomplete"


def test_a_skipped_symlink_is_incomplete(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(CLEAN_PYTHON)
    try:
        (tmp_path / "link").symlink_to(tmp_path / "main.py")
    except OSError:  # pragma: no cover - a filesystem without symlinks
        pytest.skip("this filesystem does not support symbolic links")
    report, code = scan_with_recorded_registries(tmp_path)
    assert report["skipped_files"] == 1
    assert code == EXIT_INCOMPLETE


def test_an_ignored_folder_is_never_read(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(CLEAN_PYTHON)
    hidden = tmp_path / "node_modules"
    hidden.mkdir()
    (hidden / "evil.js").write_text("const = ;\n")
    report, _ = scan_with_recorded_registries(tmp_path)
    assert not any("node_modules" in item["file"] for item in report["findings"])


def test_the_scan_never_executes_the_folder(tmp_path: Path) -> None:
    marker = tmp_path / "was-run"
    (tmp_path / "setup.py").write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('x')\n"
    )
    scan_with_recorded_registries(tmp_path)
    assert not marker.exists()


# --- The command itself -----------------------------------------------------


def test_scan_writes_json_on_stdout_and_returns_the_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A secret finding needs no network, so the real scanners are used here.
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    code = main(["scan", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == EXIT_HIGH_FINDINGS
    report = json.loads(captured.out)
    assert report["exit_code"] == EXIT_HIGH_FINDINGS
    assert FAKE_KEY not in captured.out


def test_scan_can_also_write_the_report_to_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    destination = tmp_path / "out" / "report.json"
    code = main(["scan", str(tmp_path), "--output", str(destination)])
    capsys.readouterr()
    assert code == EXIT_HIGH_FINDINGS
    written = json.loads(destination.read_text())
    assert written["exit_code"] == EXIT_HIGH_FINDINGS
    assert FAKE_KEY not in destination.read_text()


def test_no_folder_argument_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as raised:
        main(["scan"])
    assert raised.value.code == EXIT_USAGE


def test_an_unknown_command_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as raised:
        main(["frobnicate"])
    assert raised.value.code == EXIT_USAGE


# --- No arguments: scan the current folder ----------------------------------


def test_no_arguments_scans_the_current_folder(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    code = main([])
    captured = capsys.readouterr()
    assert code == EXIT_HIGH_FINDINGS
    assert "ShipSafe: Do not ship" in captured.out
    assert "Next step:" in captured.out
    assert "aws-access-key-id" in captured.out
    assert FAKE_KEY not in captured.out


def test_no_arguments_reports_what_was_not_checked(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "main.py").write_text(CLEAN_PYTHON)
    monkeypatch.chdir(tmp_path)

    def failed_risky_code(tree, npm=None, pypi=None, osv=None):
        result = _offline_scanners(tree, npm=npm, pypi=pypi, osv=osv)
        result.scanner_states[ScannerName.RISKY_CODE.value] = ScannerState.FAILED
        return result

    monkeypatch.setattr("app.cli.run_scanners", failed_risky_code)
    code = main([])
    captured = capsys.readouterr()
    assert code == EXIT_INCOMPLETE
    assert "Not checked: risky_code failed" in captured.out
    assert "An incomplete scan is not a clean result." in captured.out


def test_no_arguments_writes_the_html_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    main(["--html", "report.html"])
    capsys.readouterr()
    written = (tmp_path / "report.html").read_text()
    assert written.startswith("<!DOCTYPE html>")
    assert FAKE_KEY not in written


def test_scan_writes_the_html_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{FAKE_KEY}"\n')
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    destination = tmp_path / "out" / "report.html"
    code = main(["scan", str(tmp_path), "--html", str(destination)])
    capsys.readouterr()
    assert code == EXIT_HIGH_FINDINGS
    assert destination.read_text().startswith("<!DOCTYPE html>")
    assert FAKE_KEY not in destination.read_text()


def test_the_summary_has_no_colour_when_colour_is_off() -> None:
    report = build_report(
        source="folder:x",
        findings=[finding()],
        scanner_states=ALL_OK,
        skipped_files=0,
        notes=[],
        verdict=Verdict.DO_NOT_SHIP,
        exit_code=EXIT_HIGH_FINDINGS,
    )
    lines = summary_lines(report, EXIT_HIGH_FINDINGS, False)
    assert not any("\033[" in line for line in lines)
    assert summary_lines(report, EXIT_HIGH_FINDINGS, True)[0].startswith("\033[")


def test_the_help_text_states_the_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["scan", "--help"])
    assert raised.value.code == 0
    text = capsys.readouterr().out
    for expected in (
        "0  no critical or high finding",
        "1  at least one critical or high finding",
        "2  the scan is incomplete",
        "3  the command could not be run",
    ):
        assert expected in text
