"""The ``shipsafe scan <folder>`` command.

This runs the same four scanners over a folder on this machine that the server
runs over a clone or an upload, so a finding has the same rule, severity and
fingerprint in both places. Nothing in the folder is executed and none of its
packages are installed; the folder's own configuration and rule files are
never used.

The report is printed to stdout as JSON, so it can be piped into ``jq`` or read
by a CI job. Anything ShipSafe has to say about the run itself - a scanner that
could not start, a refused folder - goes to stderr, so stdout stays a single
JSON document.

Exit codes:

| Code | Meaning                                                  |
|------|----------------------------------------------------------|
| 0    | No critical or high finding, and every check finished     |
| 1    | At least one critical or high finding                     |
| 2    | The scan is incomplete: a scanner failed, files were      |
|      | skipped, or the folder could not be read                  |
| 3    | The command could not be run: bad arguments               |

A critical or high finding outranks an incomplete scan, exactly as the verdict
rules do: code that must not ship is reported as such even when part of it was
not checked. A folder that could not be read at all is incomplete, never clean.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .config import VERSION
from .fetch import IntakeError, load_from_folder
from .models import (
    SEVERITY_RANK,
    Finding,
    ScannerName,
    ScannerState,
    Severity,
    Verdict,
)
from .registries import NpmRegistry, OsvClient, PyPiRegistry
from .scan import run_scanners
from .verdict import compute_verdict, has_blocking_finding, is_incomplete

EXIT_NO_HIGH_FINDINGS = 0
EXIT_HIGH_FINDINGS = 1
EXIT_INCOMPLETE = 2
EXIT_USAGE = 3

SCANNER_ORDER = tuple(scanner.value for scanner in ScannerName)
SEVERITY_ORDER = tuple(severity.value for severity in Severity)


def exit_code_for(
    findings: Sequence[Finding],
    scanner_states: dict[str, ScannerState],
    skipped_files: int,
) -> int:
    """The exit code for a finished scan.

    A critical or high finding is reported first, so a scanner that failed
    cannot hide a problem that would block shipping.
    """
    if has_blocking_finding(findings):
        return EXIT_HIGH_FINDINGS
    if is_incomplete(scanner_states, skipped_files):
        return EXIT_INCOMPLETE
    return EXIT_NO_HIGH_FINDINGS


def build_report(
    source: str,
    findings: Sequence[Finding],
    scanner_states: dict[str, ScannerState],
    skipped_files: int,
    notes: Sequence[str],
    verdict: Verdict,
    exit_code: int,
) -> dict[str, Any]:
    """The JSON report. Findings hold the masked snippet only, never a value."""
    ordered = sorted(
        findings,
        key=lambda item: (SEVERITY_RANK[item.severity], item.file, item.line, item.rule),
    )
    return {
        "shipsafe_version": VERSION,
        "source": source,
        "verdict": verdict.value,
        "exit_code": exit_code,
        "counts": {
            severity: sum(1 for item in ordered if item.severity.value == severity)
            for severity in SEVERITY_ORDER
        },
        "scanner_states": {
            name: scanner_states[name].value if name in scanner_states else "not_run"
            for name in SCANNER_ORDER
        },
        "skipped_files": skipped_files,
        "notes": list(notes),
        "findings": [
            {
                "scanner": item.scanner.value,
                "rule": item.rule,
                "severity": item.severity.value,
                "file": item.file,
                "line": item.line,
                "masked_snippet": item.masked_snippet,
                "fingerprint": item.fingerprint,
                "subject": item.subject,
            }
            for item in ordered
        ],
    }


def refused_report(folder: str, message: str) -> dict[str, Any]:
    """The report for a folder ShipSafe would not read.

    It is written so the exit code and the report agree: the scan did not
    complete, so nothing here may be read as a clean result.
    """
    return build_report(
        source=f"folder:{folder}",
        findings=[],
        scanner_states={},
        skipped_files=0,
        notes=[message],
        verdict=Verdict.INCOMPLETE,
        exit_code=EXIT_INCOMPLETE,
    )


def scan_folder(
    folder: str,
    npm: NpmRegistry | None = None,
    pypi: PyPiRegistry | None = None,
    osv: OsvClient | None = None,
) -> tuple[dict[str, Any], int]:
    """Scan a folder and return its report and exit code.

    The registry clients can be supplied so a test can answer from recorded
    responses. Left alone, the real public registries are used.
    """
    try:
        tree = load_from_folder(folder)
    except IntakeError as error:
        return refused_report(folder, error.message), EXIT_INCOMPLETE

    result = run_scanners(tree, npm=npm, pypi=pypi, osv=osv)
    verdict = compute_verdict(
        result.findings, result.scanner_states, result.skipped_files
    )
    code = exit_code_for(
        result.findings, result.scanner_states, result.skipped_files
    )
    report = build_report(
        source=result.source,
        findings=result.findings,
        scanner_states=result.scanner_states,
        skipped_files=result.skipped_files,
        notes=result.notes,
        verdict=verdict,
        exit_code=code,
    )
    return report, code


def _emit(report: dict[str, Any], output: str | None) -> None:
    document = json.dumps(report, indent=2, ensure_ascii=False)
    sys.stdout.write(document + "\n")
    if output is None:
        return
    destination = Path(output)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(document + "\n", encoding="utf-8")
    except OSError as error:
        # The report is already on stdout, so a failed write is not fatal. It is
        # still reported, because a caller reading the file would find nothing.
        sys.stderr.write(f"shipsafe: could not write {output}: {error.strerror}\n")


class _Parser(argparse.ArgumentParser):
    """Argument parsing that keeps its own exit code.

    argparse exits with 2 on a usage error, which is this command's code for an
    incomplete scan. A usage error is not a scan result, so it gets its own.
    """

    def error(self, message: str) -> None:  # pragma: no cover - argparse plumbing
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


EXIT_CODE_HELP = """\
exit codes:
  0  no critical or high finding, and every check finished
  1  at least one critical or high finding
  2  the scan is incomplete: a scanner failed, files were skipped,
     or the folder could not be read
  3  the command could not be run
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="shipsafe",
        description=(
            "Check a folder with ShipSafe's own scanners. ShipSafe reads the "
            "code; it never runs it and never installs its packages."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    scan = commands.add_parser(
        "scan",
        help="scan a folder and print a JSON report",
        description="Scan a folder and print a JSON report on stdout.",
        epilog=EXIT_CODE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("folder", help="the folder to scan")
    scan.add_argument(
        "--output",
        metavar="PATH",
        default=None,
        help="also write the JSON report to this file",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return its exit code."""
    # Library logging goes to stderr, so stdout stays one JSON document.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

    parser = _build_parser()
    arguments = parser.parse_args(argv)
    if arguments.command != "scan":  # pragma: no cover - argparse requires scan
        parser.error("the only command is scan")

    report, code = scan_folder(arguments.folder)
    _emit(report, arguments.output)

    if code == EXIT_HIGH_FINDINGS:
        sys.stderr.write(
            "shipsafe: a critical or high finding was reported.\n"
        )
    elif code == EXIT_INCOMPLETE:
        sys.stderr.write(
            "shipsafe: the scan is incomplete, so this result does not cover everything.\n"
        )
    return code


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
