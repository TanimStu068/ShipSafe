"""The ``shipsafe``, ``shipsafe scan <folder>`` and ``shipsafe guard`` commands.

This runs the same four scanners over a folder on this machine that the server
runs over a clone or an upload, so a finding has the same rule, severity and
fingerprint in both places. Nothing in the folder is executed and none of its
packages are installed; the folder's own configuration and rule files are
never used.

``shipsafe`` with no arguments scans the folder you are standing in and prints
a short summary with the next step. ``shipsafe scan <folder>`` prints the full
report as JSON, so it can be piped into ``jq`` or read by a CI job. Both accept
``--html PATH``, which writes one self-contained HTML report.

Anything ShipSafe has to say about the run itself - a scanner that could not
start, a refused folder - goes to stderr, so stdout stays a single document.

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
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .apply import ApplyError, apply_patch, undo as undo_apply, write_snapshot
from .config import VERSION
from .fetch import IntakeError, load_from_folder
from .guard import GuardError, add_ignore, install_hook
from .history import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_COMMITS,
    DEFAULT_MAX_SECONDS,
    HistoryError,
    scan_history,
)
from .models import (
    SEVERITY_RANK,
    Finding,
    ScannerName,
    ScannerState,
    Severity,
    Verdict,
)
from .registries import NpmRegistry, OsvClient, PyPiRegistry
from .report_html import render_html_report
from .sanitize import redact_report, secret_values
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
    scanner_failures: dict[str, str] | None = None,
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
        "scanner_failures": dict(scanner_failures or {}),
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
    history: bool = False,
    history_max_commits: int = DEFAULT_MAX_COMMITS,
    history_max_bytes: int = DEFAULT_MAX_BYTES,
    history_max_seconds: float = DEFAULT_MAX_SECONDS,
) -> tuple[dict[str, Any], int]:
    """Scan a folder and return its report and exit code.

    The registry clients can be supplied so a test can answer from recorded
    responses. Left alone, the real public registries are used.

    ``history`` adds an optional deep scan of the folder's git history for
    secrets that were deleted from the current files. It is off by default.
    """
    try:
        tree = load_from_folder(folder)
    except IntakeError as error:
        return refused_report(folder, error.message), EXIT_INCOMPLETE

    # Record what this scan read, so `shipsafe fix` can prove afterwards that
    # the file it is about to change is still the file that was scanned.
    try:
        write_snapshot(Path(folder).resolve(), tree)
    except OSError:
        sys.stderr.write(
            "shipsafe: could not record the scan snapshot, so `shipsafe fix` "
            "will refuse to change files in this folder.\n"
        )

    # Every secret value in the tree, kept only for the length of this call.
    # The report is redacted with it before it is returned, so a value that one
    # scanner quoted into another scanner's snippet can never be printed.
    secrets = secret_values((item.path, item.text) for item in tree.files)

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
        scanner_failures=result.scanner_failures,
    )
    if not history:
        return redact_report(report, secrets), code

    try:
        history_scan = scan_history(
            folder,
            max_commits=history_max_commits,
            max_bytes=history_max_bytes,
            max_seconds=history_max_seconds,
        )
    except HistoryError as error:
        history_scan = None
        report["history"] = {
            "scanned": False,
            "complete": False,
            "commits_scanned": 0,
            "bytes_read": 0,
            "limits": {},
            "notes": [str(error)],
            "findings": [],
        }
        # A high or critical finding outranks an incomplete result, so the
        # code only moves up to "incomplete" when nothing already blocks.
        if code != EXIT_HIGH_FINDINGS:
            code = EXIT_INCOMPLETE
        report["exit_code"] = code
        return redact_report(report, secrets), code

    report["history"] = history_scan.as_dict()
    history_findings = report["history"]["findings"]
    if any(item["severity"] in ("critical", "high") for item in history_findings):
        code = EXIT_HIGH_FINDINGS
    elif not history_scan.complete and code == EXIT_NO_HIGH_FINDINGS:
        # A history that was cut off is never a complete result.
        code = EXIT_INCOMPLETE
    report["exit_code"] = code
    report["verdict"] = (
        Verdict.DO_NOT_SHIP.value
        if code == EXIT_HIGH_FINDINGS
        else Verdict.INCOMPLETE.value
        if code == EXIT_INCOMPLETE
        else report["verdict"]
    )
    return redact_report(report, secrets), code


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


def _write_html(report: dict[str, Any], destination: str) -> None:
    """Write one self-contained HTML report, and say so if it cannot be written."""
    path = Path(destination)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_html_report(report), encoding="utf-8")
    except OSError as error:
        sys.stderr.write(f"shipsafe: could not write {destination}: {error.strerror}\n")
        return
    sys.stderr.write(f"shipsafe: wrote the HTML report to {destination}\n")


def _colour(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def summary_lines(report: dict[str, Any], code: int, colour: bool) -> list[str]:
    """The short summary and next step printed by ``shipsafe`` with no arguments."""
    verdict = str(report.get("verdict", "Scan incomplete"))
    counts = report.get("counts") or {}
    skipped = checks_skipped_for_summary(report)

    if code == EXIT_HIGH_FINDINGS:
        tone = "1;31"
        next_step = (
            "Next step: fix the critical and high findings below, then run "
            "shipsafe again."
        )
    elif code == EXIT_INCOMPLETE:
        tone = "1;37"
        next_step = (
            "Next step: make the checks that did not finish run, then run "
            "shipsafe again. An incomplete scan is not a clean result."
        )
    elif verdict == "Review before shipping":
        tone = "1;33"
        next_step = (
            "Next step: read the medium and low findings and decide on each one "
            "before shipping."
        )
    else:
        tone = "1;32"
        next_step = (
            "Next step: nothing from these checks blocks shipping. Keep the "
            "report with the release."
        )

    lines = [
        _colour(f"ShipSafe: {verdict}", tone, colour),
        f"  {int(counts.get('critical', 0))} critical  "
        f"{int(counts.get('high', 0))} high  "
        f"{int(counts.get('medium', 0))} medium  "
        f"{int(counts.get('low', 0))} low",
    ]
    if skipped:
        lines.append(f"  Not checked: {'; '.join(skipped)}")
    for item in report.get("findings", [])[:3]:
        lines.append(
            f"  {item['severity']}  {item['rule']}  {item['file']}:{item['line']}"
        )
    if len(report.get("findings", [])) > 3:
        lines.append(f"  ... and {len(report['findings']) - 3} more")
    lines.append(_colour(next_step, tone, colour))
    lines.append("  Full report: shipsafe scan . --output shipsafe-report.json")
    lines.append("  HTML report: shipsafe scan . --html shipsafe-report.html")
    return lines


def checks_skipped_for_summary(report: dict[str, Any]) -> list[str]:
    """One short line per check that did not finish, for the summary."""
    skipped: list[str] = []
    for name, state in (report.get("scanner_states") or {}).items():
        plain = str(getattr(state, "value", state))
        if plain != "ok":
            skipped.append(f"{name} {plain}")
    files = report.get("skipped_files") or 0
    if isinstance(files, int) and files > 0:
        skipped.append(f"{files} file(s) not read")
    return skipped


def _colour_enabled() -> bool:
    """Colour only on a terminal, and never when ``NO_COLOR`` is set."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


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
    commands = parser.add_subparsers(dest="command", required=False, metavar="command")

    # Options for the no-argument run, which scans the current folder.
    parser.add_argument(
        "--output",
        metavar="PATH",
        default=None,
        help="with no command: also write the JSON report to this file",
    )
    parser.add_argument(
        "--html",
        metavar="PATH",
        default=None,
        help="write one self-contained HTML report to this file",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="also scan git history for secrets deleted from the current files",
    )
    parser.add_argument(
        "--history-max-commits",
        type=int,
        default=DEFAULT_MAX_COMMITS,
        metavar="N",
        help=f"how many commits to examine (default {DEFAULT_MAX_COMMITS})",
    )
    parser.add_argument(
        "--history-max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=f"stop after reading this many bytes (default {DEFAULT_MAX_BYTES})",
    )
    parser.add_argument(
        "--history-max-seconds",
        type=float,
        default=DEFAULT_MAX_SECONDS,
        metavar="SECONDS",
        help=f"stop after this much time (default {DEFAULT_MAX_SECONDS:g})",
    )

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
    scan.add_argument(
        "--html",
        metavar="PATH",
        default=None,
        help="also write one self-contained HTML report to this file",
    )
    scan.add_argument(
        "--history",
        action="store_true",
        help=(
            "also scan the folder's git history for secrets that were deleted "
            "from the current files (off by default)"
        ),
    )
    scan.add_argument(
        "--history-max-commits",
        type=int,
        default=DEFAULT_MAX_COMMITS,
        metavar="N",
        help=f"how many commits to examine (default {DEFAULT_MAX_COMMITS})",
    )
    scan.add_argument(
        "--history-max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=f"stop after reading this many bytes (default {DEFAULT_MAX_BYTES})",
    )
    scan.add_argument(
        "--history-max-seconds",
        type=float,
        default=DEFAULT_MAX_SECONDS,
        metavar="SECONDS",
        help=f"stop after this much time (default {DEFAULT_MAX_SECONDS:g})",
    )

    fix = commands.add_parser(
        "fix",
        help="apply a ShipSafe patch to this folder, after backing the file up",
        description=(
            "Apply a patch ShipSafe generated to the folder you are standing in. "
            "The file is backed up first, the patch is refused if the file changed "
            "since the scan, and the folder is scanned again afterwards. Nothing is "
            "pushed anywhere."
        ),
        epilog=EXIT_CODE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    fix.add_argument("patch", help="the .patch file downloaded from ShipSafe")

    commands.add_parser(
        "undo",
        help="restore the files of the most recent `shipsafe fix`",
        description=(
            "Put back the files of the most recent `shipsafe fix` in the folder "
            "you are standing in, then scan the folder again."
        ),
        epilog=EXIT_CODE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    guard = commands.add_parser(
        "guard",
        help="install and maintain the git pre-push guard",
        description=(
            "Install a git pre-push hook that scans the commits being pushed and "
            "blocks the push on a new high or critical finding."
        ),
    )
    guard_commands = guard.add_subparsers(
        dest="guard_command", required=True, metavar="guard command"
    )

    guard_commands.add_parser(
        "install",
        help="write the pre-push hook, never replacing an existing one",
        description=(
            "Write .git/hooks/pre-push. An existing hook is never overwritten: "
            "ShipSafe refuses and tells you to merge it by hand."
        ),
    )

    ignore = guard_commands.add_parser(
        "ignore",
        help="accept one finding in the baseline, with a written reason",
        description=(
            "Record one finding fingerprint in .shipsafe-baseline.json so it "
            "stops blocking pushes. A written reason is required."
        ),
    )
    ignore.add_argument("fingerprint", help="the fingerprint printed by the guard")
    ignore.add_argument(
        "--reason",
        required=True,
        help="why this finding is accepted (required, and stored in the baseline)",
    )
    ignore.add_argument("--rule", default="", help="the rule name, for the record")
    ignore.add_argument("--file", default="", help="the file, for the record")
    ignore.add_argument("--line", type=int, default=0, help="the line, for the record")

    guard_commands.add_parser(
        "check",
        help="run the guard by hand against a ref line on stdin",
        description=(
            "The same check the installed hook runs. Git's "
            "'<local ref> <local sha> <remote ref> <remote sha>' lines are read "
            "from stdin."
        ),
    )

    add = commands.add_parser(
        "add",
        help="check a package, then install the exact version that was checked",
        description=(
            "Check a package on the public registry - that it exists, its age, "
            "how close the name is to a popular package, known vulnerabilities "
            "and install scripts - and then install the exact version that was "
            "checked. This is the only ShipSafe command that installs anything, "
            "it only ever installs into the folder you are standing in, and it "
            "only runs because you typed it."
        ),
        epilog=ADD_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_commands = add.add_subparsers(
        dest="add_ecosystem", required=True, metavar="npm | pip"
    )
    for ecosystem, label in (("npm", "npm"), ("pip", "PyPI")):
        subcommand = add_commands.add_parser(
            ecosystem,
            help=f"check and install an {label} package",
            description=f"Check and install one {label} package into the current folder.",
            epilog=ADD_HELP,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        subcommand.add_argument(
            "package",
            help=(
                "name, or name@version for npm and name==version for pip. "
                "A version range is refused."
            ),
        )
        subcommand.add_argument(
            "--yes",
            action="store_true",
            help="do not ask before installing a package with warnings",
        )
        subcommand.add_argument(
            "--dry-run",
            action="store_true",
            help="check and print the install command, but install nothing",
        )
        if ecosystem == "npm":
            subcommand.add_argument(
                "--allow-scripts",
                action="store_true",
                help=(
                    "let npm run the package's install scripts. Off by default: "
                    "an install script runs code from the package on this machine."
                ),
            )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return its exit code."""
    # Library logging goes to stderr, so stdout stays one JSON document.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

    parser = _build_parser()
    arguments = parser.parse_args(argv)
    if arguments.command is None:
        return _scan_here(arguments)
    if arguments.command == "add":
        return _add(arguments)
    if arguments.command == "guard":
        return _guard(arguments)
    if arguments.command == "fix":
        return _fix(arguments)
    if arguments.command == "undo":
        return _undo(arguments)
    if arguments.command != "scan":  # pragma: no cover - argparse requires a command
        parser.error("the only commands are scan, fix, undo, guard and add")

    report, code = _scan(arguments.folder, arguments)
    _emit(report, arguments.output)
    if arguments.html:
        _write_html(report, arguments.html)

    if code == EXIT_HIGH_FINDINGS:
        sys.stderr.write(
            "shipsafe: a critical or high finding was reported.\n"
        )
    elif code == EXIT_INCOMPLETE:
        sys.stderr.write(
            "shipsafe: the scan is incomplete, so this result does not cover everything.\n"
        )
    return code


def _scan(folder: str, arguments: argparse.Namespace) -> tuple[dict[str, Any], int]:
    return scan_folder(
        folder,
        history=arguments.history,
        history_max_commits=arguments.history_max_commits,
        history_max_bytes=arguments.history_max_bytes,
        history_max_seconds=arguments.history_max_seconds,
    )



def _scan_here(arguments: argparse.Namespace) -> int:
    """``shipsafe`` with no command: scan the current folder and summarise it."""
    report, code = _scan(".", arguments)
    if arguments.output:
        _emit_to_file(report, arguments.output)
    if arguments.html:
        _write_html(report, arguments.html)
    for line in summary_lines(report, code, _colour_enabled()):
        sys.stdout.write(line + "\n")
    return code


def _emit_to_file(report: dict[str, Any], output: str) -> None:
    destination = Path(output)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    except OSError as error:
        sys.stderr.write(f"shipsafe: could not write {output}: {error.strerror}\n")


ADD_HELP = """\
exit codes:
  0  the package was installed
  1  blocked: the package is missing or has a known vulnerability
  2  nothing was installed: you declined, or a check could not run
  3  the command could not be run

ShipSafe installs into the folder you are standing in, and only because you
typed this command. `shipsafe scan` and `shipsafe guard` never install
anything. npm install scripts are disabled unless you pass --allow-scripts.
"""


def _add(arguments: argparse.Namespace) -> int:
    """Run ``shipsafe add npm|pip <package>``."""
    from .add import AddError, Request
    from .add import add as add_package
    from .add import parse_specifier
    from .manifests import NPM, PYPI

    ecosystem = NPM if arguments.add_ecosystem == "npm" else PYPI
    try:
        name, version = parse_specifier(ecosystem, arguments.package)
    except AddError as error:
        sys.stderr.write(f"shipsafe: {error}\n")
        return EXIT_USAGE

    request = Request(
        ecosystem=ecosystem,
        name=name,
        version=version,
        project=Path.cwd(),
        allow_scripts=bool(getattr(arguments, "allow_scripts", False)),
        assume_yes=arguments.yes,
        dry_run=arguments.dry_run,
    )
    result = add_package(request)
    stream = sys.stdout if result.exit_code == 0 else sys.stderr
    stream.write("\n".join(result.lines) + "\n")
    return result.exit_code


def _report_after_change(action: str, files: list[str]) -> int:
    """Say what was changed, then rescan the folder and print the summary."""
    for name in files:
        sys.stdout.write(f"shipsafe: {action} {name}\n")
    report, code = scan_folder(".")
    for line in summary_lines(report, code, _colour_enabled()):
        sys.stdout.write(line + "\n")
    return code


def _fix(arguments: argparse.Namespace) -> int:
    """Apply a downloaded patch to this folder, after a backup."""
    try:
        patch = Path(arguments.patch).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        sys.stderr.write(f"shipsafe: could not read {arguments.patch}\n")
        return EXIT_USAGE
    try:
        result = apply_patch(Path.cwd(), patch)
    except ApplyError as error:
        sys.stderr.write(f"shipsafe: {error}\n")
        return EXIT_USAGE
    sys.stdout.write(f"shipsafe: backup {result.backup_id}\n")
    sys.stdout.write("shipsafe: run `shipsafe undo` to put the file back.\n")
    return _report_after_change("changed", result.files)


def _undo(arguments: argparse.Namespace) -> int:
    """Restore the files of the most recent `shipsafe fix`."""
    try:
        result = undo_apply(Path.cwd())
    except ApplyError as error:
        sys.stderr.write(f"shipsafe: {error}\n")
        return EXIT_USAGE
    return _report_after_change("restored", result.files)


def _guard(arguments: argparse.Namespace) -> int:
    """Run one ``shipsafe guard`` subcommand."""
    if arguments.guard_command == "check":
        from .guard import main as guard_main

        return guard_main(["check"])

    try:
        from .guard import find_repository

        repository = find_repository(".")
        if arguments.guard_command == "install":
            result = install_hook(repository)
            sys.stdout.write(f"shipsafe: wrote {result.hook_path}\n")
            if result.baseline_created:
                sys.stdout.write(f"shipsafe: created {result.baseline_path}\n")
            sys.stdout.write(
                "shipsafe: the hook scans the commits being pushed and blocks a new "
                "high or critical finding. `git push --no-verify` bypasses it; the "
                "GitHub Action is the second gate.\n"
            )
            return EXIT_NO_HIGH_FINDINGS

        path = add_ignore(
            repository,
            arguments.fingerprint,
            arguments.reason,
            rule=arguments.rule,
            file=arguments.file,
            line=arguments.line,
        )
        sys.stdout.write(f"shipsafe: recorded {arguments.fingerprint} in {path}\n")
        return EXIT_NO_HIGH_FINDINGS
    except GuardError as error:
        sys.stderr.write(f"shipsafe: {error}\n")
        return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
