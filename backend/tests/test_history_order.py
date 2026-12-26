"""Two scans stored in the same second must still come back newest first.

``created_at`` is written to the second. The History screen offers "Compare
with the scan before", which pairs a scan with the next row in the list, so an
arbitrary order between two scans made in the same second would compare a scan
with the one after it and report a fixed finding as new.
"""

from __future__ import annotations

from pathlib import Path

from app.db import ScanStore
from app.models import Finding, ScannerName, ScannerState, Severity, Verdict


def _store_scan(store: ScanStore, rule: str) -> str:
    return store.create_scan(
        source="zip",
        status="complete",
        verdict=Verdict.DO_NOT_SHIP,
        findings=[
            Finding(
                scanner=ScannerName.RISKY_CODE,
                rule=rule,
                severity=Severity.HIGH,
                file="app/report.py",
                line=5,
                masked_snippet="a masked line",
                fingerprint=f"fp-{rule}",
            )
        ],
        scanner_states={ScannerName.RISKY_CODE: ScannerState.OK},
        skipped_files=0,
        notes=[],
    )


def test_scans_from_the_same_second_are_listed_newest_first(tmp_path: Path) -> None:
    store = ScanStore(tmp_path / "history.db")
    try:
        # Written back to back, so both rows share one created_at value.
        first = _store_scan(store, "first-rule")
        second = _store_scan(store, "second-rule")

        listed = [entry["id"] for entry in store.list_history()]
    finally:
        store.close()

    assert listed.index(second) < listed.index(first)


def test_the_most_common_problems_look_at_the_same_newest_scans(tmp_path: Path) -> None:
    store = ScanStore(tmp_path / "history.db")
    try:
        _store_scan(store, "older-rule")
        newest = _store_scan(store, "newest-rule")

        rows = store.most_common_problems(scans=1)
    finally:
        store.close()

    assert [row["rule"] for row in rows] == ["newest-rule"]
    assert newest
