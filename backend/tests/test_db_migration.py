"""An older database file must keep working and gain the comparison columns.

The comparison needs ``scans.coverage`` and ``findings.subject``. A database
written before those columns existed has to be upgraded in place, without
losing the scans and findings it already holds.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app.db import ScanStore
from app.models import (
    Finding,
    ScanCoverage,
    ScannerCoverage,
    ScannerName,
    ScannerState,
    Severity,
    Verdict,
)

OLD_SCHEMA = """
CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    scanner_states TEXT NOT NULL DEFAULT '{}',
    skipped_files INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL,
    masked_snippet TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def write_old_database(path: Path) -> None:
    """Build a database in the shape an earlier version wrote."""
    connection = sqlite3.connect(path)
    connection.executescript(OLD_SCHEMA)
    connection.execute(
        "INSERT INTO scans (id, source, status, verdict, created_at, scanner_states, skipped_files, notes)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "old-scan",
            "github:octocat/Hello-World",
            "complete",
            "Do not ship",
            "2026-01-01T00:00:00+00:00",
            json.dumps({"risky_code": "ok"}),
            0,
            json.dumps(["an old note"]),
        ),
    )
    connection.execute(
        "INSERT INTO findings (id, scan_id, scanner, rule, severity, file, line, masked_snippet, fingerprint, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "old-finding",
            "old-scan",
            "risky_code",
            "python-subprocess-shell-true",
            "high",
            "app/report.py",
            5,
            'subprocess.check_output("tar " + filename, shell=True)',
            "fp-old",
            "2026-01-01T00:00:00+00:00",
        ),
    )
    connection.commit()
    connection.close()


def test_an_old_database_is_upgraded_without_losing_data(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    write_old_database(path)

    store = ScanStore(path)
    try:
        record = store.get_scan("old-scan")
    finally:
        store.close()

    assert record is not None
    # The rows that were already there survived.
    assert record["source"] == "github:octocat/Hello-World"
    assert record["verdict"] == "Do not ship"
    assert record["notes"] == ["an old note"]
    assert len(record["findings"]) == 1
    assert record["findings"][0]["fingerprint"] == "fp-old"
    assert record["findings"][0]["masked_snippet"].endswith("shell=True)")
    # The new columns exist and hold the empty value an old row has no data for.
    assert record["coverage"] == {}
    assert record["findings"][0]["subject"] == ""


def test_an_upgraded_database_still_writes_coverage_and_subject(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    write_old_database(path)

    store = ScanStore(path)
    try:
        scan_id = store.create_scan(
            source="zip",
            status="complete",
            verdict=Verdict.DO_NOT_SHIP,
            findings=[
                Finding(
                    scanner=ScannerName.PACKAGES,
                    rule="package-not-found",
                    severity=Severity.MEDIUM,
                    file="package.json",
                    line=1,
                    masked_snippet="left-pad",
                    fingerprint="fp-new",
                    subject="left-pad",
                )
            ],
            scanner_states={ScannerName.PACKAGES: ScannerState.OK},
            skipped_files=0,
            notes=[],
            coverage=ScanCoverage(
                tree_paths={"package.json"},
                scanners={
                    ScannerName.PACKAGES.value: ScannerCoverage(
                        checked_files={"package.json"}
                    )
                },
            ),
        )
        record = store.get_scan(scan_id)
    finally:
        store.close()

    assert record is not None
    assert record["findings"][0]["subject"] == "left-pad"
    assert record["coverage"]["scanners"]["packages"]["checked_files"] == ["package.json"]


def test_upgrading_twice_is_harmless(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    write_old_database(path)

    ScanStore(path).close()
    store = ScanStore(path)
    try:
        record = store.get_scan("old-scan")
    finally:
        store.close()

    assert record is not None
    assert len(record["findings"]) == 1
