"""Runs the scanners over an intake result and turns that into a stored scan.

Only the secrets scanner exists in this task. The other three scanners are
reported as ``not_run``, which makes the verdict "Scan incomplete" unless a
high or critical secret was found. That is the honest answer from blueprint
section 4: a scanner that did not finish must never produce a clean result.
"""

from __future__ import annotations

import logging

from .fetch import SourceTree
from .models import ScanResult, ScannerName, ScannerState
from .scanners import scan_secrets

logger = logging.getLogger("shipsafe.scan")

PLANNED_SCANNERS = (
    ScannerName.SECRETS,
    ScannerName.PACKAGES,
    ScannerName.VULNERABILITIES,
    ScannerName.RISKY_CODE,
)


def run_scanners(tree: SourceTree) -> ScanResult:
    """Scan an intake result. Never logs or returns file content."""
    result = ScanResult(source=tree.source, skipped_files=tree.skipped_files)
    result.notes.extend(tree.notes)

    files = [(item.path, item.text) for item in tree.files]
    for scanner in PLANNED_SCANNERS:
        if scanner is not ScannerName.SECRETS:
            result.scanner_states[scanner.value] = ScannerState.NOT_RUN
            continue
        try:
            result.findings.extend(scan_secrets(files))
            result.scanner_states[scanner.value] = ScannerState.OK
        except Exception:
            # The exception text can quote scanned content, so only the
            # scanner name is logged.
            logger.error("scanner %s failed", scanner.value)
            result.scanner_states[scanner.value] = ScannerState.FAILED
            result.notes.append("The secrets scanner failed.")

    result.findings = result.sorted_findings()
    logger.info(
        "scan finished source=%s files=%d findings=%d skipped=%d",
        tree.source,
        len(tree.files),
        len(result.findings),
        tree.skipped_files,
    )
    return result
