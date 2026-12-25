"""Runs the scanners over an intake result and turns that into a stored scan.

The secrets and risky-code scanners need no network. The package and
vulnerability scanners call the public npm registry, PyPI and OSV. If any
scanner cannot finish - a registry that could not be reached, Semgrep that is
missing, times out or could not parse a file - the scanner is marked failed and
the verdict becomes "Scan incomplete" unless a high or critical finding already
blocks shipping.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from .fetch import SourceTree
from .manifests import parse_manifests
from .models import ScanCoverage, ScanResult, ScannerCoverage, ScannerName, ScannerState
from .registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from .scanners import (
    RiskyCodeUnavailable,
    scan_packages,
    scan_risky_code,
    scan_secrets,
    scan_vulnerabilities,
)
from .config import SCAN_TIMEOUT_SECONDS
from .progress import (
    SCANNER_FAILED,
    SCANNER_FINISHED,
    SCANNER_INCOMPLETE,
)

logger = logging.getLogger("shipsafe.scan")

PLANNED_SCANNERS = (
    ScannerName.SECRETS,
    ScannerName.PACKAGES,
    ScannerName.VULNERABILITIES,
    ScannerName.RISKY_CODE,
)

# One cache per process, shared by every scan, so a rescan reuses the answers.
_SHARED_CACHE = TimedCache()


def run_scanners(
    tree: SourceTree,
    npm: NpmRegistry | None = None,
    pypi: PyPiRegistry | None = None,
    osv: OsvClient | None = None,
    on_scanner: Callable[[str, str], None] | None = None,
    timeout_seconds: float | None = SCAN_TIMEOUT_SECONDS,
) -> ScanResult:
    """Scan an intake result. Never logs or returns file content.

    ``on_scanner`` is called with ``(scanner name, state)`` before and after
    each scanner, so the Progress screen can show them ticking off. It receives
    only ShipSafe's own scanner names and states: ``running`` first, then
    ``finished``, ``incomplete`` or ``failed``. ``finished`` means the scanner
    ran to the end and says nothing about what it found.

    The network scanners stop once ``timeout_seconds`` has passed. A scanner
    that stops early is marked failed, so the verdict is "Scan incomplete" and
    never a clean result for code that was not checked.
    """
    deadline = (
        time.monotonic() + timeout_seconds if timeout_seconds is not None else None
    )
    result = ScanResult(source=tree.source, skipped_files=tree.skipped_files)
    result.notes.extend(tree.notes)
    coverage = result.coverage
    coverage.tree_paths = {item.path for item in tree.files}
    coverage.skipped_paths = set(tree.skipped_paths)
    coverage.unreadable_paths = set(tree.binary_paths)

    files = [(item.path, item.text) for item in tree.files]
    manifest = parse_manifests(files)
    npm = npm or NpmRegistry(cache=_SHARED_CACHE)
    pypi = pypi or PyPiRegistry(cache=_SHARED_CACHE)
    osv = osv or OsvClient(cache=_SHARED_CACHE)

    def announce(scanner: ScannerName, state: str) -> None:
        if on_scanner is None:
            return
        try:
            on_scanner(scanner.value, state)
        except Exception:  # pragma: no cover - progress must never break a scan
            logger.error("progress callback failed")

    for scanner in PLANNED_SCANNERS:
        scanner_coverage = ScannerCoverage()
        coverage.scanners[scanner.value] = scanner_coverage
        announce(scanner, "running")
        try:
            if scanner is ScannerName.SECRETS:
                result.findings.extend(scan_secrets(files, scanner_coverage))
            elif scanner is ScannerName.PACKAGES:
                outcome = scan_packages(
                    manifest, npm, pypi, coverage=scanner_coverage, deadline=deadline
                )
                result.findings.extend(outcome.findings)
                _add_notes(result, outcome.notes)
                if outcome.failed:
                    result.scanner_failures[scanner.value] = (
                        outcome.failure_reason
                        or "The package check could not finish."
                    )
                    raise _ScannerFailed
            elif scanner is ScannerName.VULNERABILITIES:
                outcome = scan_vulnerabilities(
                    manifest, osv, coverage=scanner_coverage, deadline=deadline
                )
                result.findings.extend(outcome.findings)
                _add_notes(result, outcome.notes)
                if outcome.failed:
                    result.scanner_failures[scanner.value] = (
                        outcome.failure_reason
                        or "The advisory check could not finish."
                    )
                    raise _ScannerFailed
            else:
                outcome = scan_risky_code(files, scanner_coverage)
                result.findings.extend(outcome.findings)
                _add_notes(result, outcome.notes)
                if outcome.incomplete:
                    # Part of the code was not parsed, so the scanner ran but
                    # could not check everything it was given.
                    result.scanner_failures[scanner.value] = (
                        outcome.failure_reason
                        or "Some files could not be parsed, so part of the "
                        "code was not checked."
                    )
                    raise _ScannerIncomplete
            result.scanner_states[scanner.value] = ScannerState.OK
            result.read_coverage[scanner.value] = ScannerCoverage(
                checked_files=set(scanner_coverage.checked_files),
                unchecked_files=set(scanner_coverage.unchecked_files),
                known_subjects=set(scanner_coverage.known_subjects),
                checked_subjects=set(scanner_coverage.checked_subjects),
            )
            announce(scanner, SCANNER_FINISHED)
        except _ScannerIncomplete:
            result.scanner_states[scanner.value] = ScannerState.FAILED
            announce(scanner, SCANNER_INCOMPLETE)
        except _ScannerFailed:
            result.scanner_states[scanner.value] = ScannerState.FAILED
            announce(scanner, SCANNER_FAILED)
        except RiskyCodeUnavailable:
            # Semgrep is missing, timed out or answered with something
            # unexpected. The reason is ShipSafe's own text, not scanned code.
            logger.error("scanner %s could not run", scanner.value)
            result.scanner_states[scanner.value] = ScannerState.FAILED
            result.scanner_failures[scanner.value] = (
                "The risky-code scanner could not run."
            )
            _add_notes(
                result,
                [
                    "The risky-code scanner could not run, so risky code was not checked."
                ],
            )
            announce(scanner, SCANNER_FAILED)
        except Exception:
            # The exception text can quote scanned content, so only the
            # scanner name is logged.
            logger.error("scanner %s failed", scanner.value)
            result.scanner_states[scanner.value] = ScannerState.FAILED
            result.scanner_failures[scanner.value] = (
                f"The {scanner.value} scanner could not finish."
            )
            _add_notes(result, [f"The {scanner.value} scanner failed."])
            announce(scanner, SCANNER_FAILED)

        if result.scanner_states[scanner.value] is not ScannerState.OK:
            # Keep what this scanner really read before the stored coverage is
            # cleared. The comparison uses the cleared copy, so a finding that
            # vanished because the scanner did not finish is never called fixed.
            # A fix reads this copy to answer a narrower question: did the
            # rescan read the one place this finding is in?
            result.read_coverage[scanner.value] = ScannerCoverage(
                checked_files=set(scanner_coverage.checked_files),
                unchecked_files=set(scanner_coverage.unchecked_files),
                known_subjects=set(scanner_coverage.known_subjects),
                checked_subjects=set(scanner_coverage.checked_subjects),
            )
            scanner_coverage.checked_files.clear()
            scanner_coverage.checked_subjects.clear()

    result.findings = result.sorted_findings()
    logger.info(
        "scan finished source=%s files=%d findings=%d skipped=%d",
        tree.source,
        len(tree.files),
        len(result.findings),
        tree.skipped_files,
    )
    return result


class _ScannerFailed(Exception):
    """Raised inside the loop when a scanner reached a network and could not finish."""


class _ScannerIncomplete(Exception):
    """Raised when a scanner ran but could not check everything it was given."""


def _add_notes(result: ScanResult, notes: list[str]) -> None:
    for note in notes:
        if note not in result.notes:
            result.notes.append(note)
