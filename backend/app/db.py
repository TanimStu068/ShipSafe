"""SQLite storage for scans and findings (blueprint section 7).

The blueprint lists the columns for ``scans`` and ``findings``. Three extra
columns are added because the verdict rules need them and the blueprint's
tables have nowhere to put them: ``scanner_states``, ``skipped_files`` and
``notes`` on ``scans``, and ``created_at`` on ``findings``. This deviation is
recorded in docs/PUKU_FIELD_REPORT.md.

Only masked snippets are written. Nothing here stores a raw secret, and no
value from the scanned project is ever interpolated into SQL.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding, ScanCoverage, ScannerName, ScannerState, Severity, Verdict
from .paths import classify_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    scanner_states TEXT NOT NULL DEFAULT '{}',
    scanner_failures TEXT NOT NULL DEFAULT '{}',
    skipped_files INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '[]',
    coverage TEXT NOT NULL DEFAULT '{}',
    parent_scan_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL,
    masked_snippet TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS scans_created_at ON scans(created_at DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Columns added after the first release. A database created by an earlier
# version is upgraded in place, so an old file keeps working.
ADDED_COLUMNS = (
    ("scans", "coverage", "TEXT NOT NULL DEFAULT '{}'"),
    ("scans", "scanner_failures", "TEXT NOT NULL DEFAULT '{}'"),
    ("scans", "parent_scan_id", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "subject", "TEXT NOT NULL DEFAULT ''"),
)


class ScanStore:
    """Thread-safe wrapper around one SQLite file."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(self._path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.executescript(SCHEMA)
            self._add_missing_columns()
            self._connection.commit()

    def _add_missing_columns(self) -> None:
        """Add a column an older database file does not have yet.

        The table name is bound as a parameter to ``pragma_table_info``, the
        table-valued form of ``PRAGMA table_info``. SQLite rejects a bound
        parameter inside a PRAGMA statement itself, so the statement form
        cannot be used with a placeholder.
        """
        for table, column, definition in ADDED_COLUMNS:
            existing = {
                row["name"]
                for row in self._connection.execute(
                    "SELECT name FROM pragma_table_info(?)", (table,)
                )
            }
            if column not in existing:
                self._connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def create_scan(
        self,
        source: str,
        status: str,
        verdict: Verdict,
        findings: list[Finding],
        scanner_states: dict[str, ScannerState],
        skipped_files: int,
        notes: list[str],
        coverage: ScanCoverage | None = None,
        scanner_failures: dict[str, str] | None = None,
        parent_scan_id: str = "",
    ) -> str:
        scan_id = uuid.uuid4().hex
        created_at = _now()
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO scans
                    (id, source, status, verdict, created_at, scanner_states, scanner_failures, skipped_files, notes, coverage, parent_scan_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    source,
                    status,
                    verdict.value,
                    created_at,
                    json.dumps({name: state.value for name, state in scanner_states.items()}),
                    json.dumps(scanner_failures or {}),
                    skipped_files,
                    json.dumps(notes),
                    json.dumps(coverage.as_dict() if coverage is not None else {}),
                    parent_scan_id,
                ),
            )
            self._connection.executemany(
                """
                INSERT INTO findings
                    (id, scan_id, scanner, rule, severity, file, line, masked_snippet, fingerprint, created_at, subject)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        uuid.uuid4().hex,
                        scan_id,
                        finding.scanner.value,
                        finding.rule,
                        finding.severity.value,
                        finding.file,
                        finding.line,
                        finding.masked_snippet,
                        finding.fingerprint,
                        created_at,
                        finding.subject,
                    )
                    for finding in findings
                ],
            )
            self._connection.commit()
        return scan_id

    def get_scan(self, scan_id: str) -> dict[str, object] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if row is None:
                return None
            finding_rows = self._connection.execute(
                """
                SELECT * FROM findings WHERE scan_id = ?
                ORDER BY CASE severity
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    ELSE 3 END, file, line, rule
                """,
                (scan_id,),
            ).fetchall()
        return _scan_dict(row, finding_rows)

    def list_history(self, limit: int = 50) -> list[dict[str, object]]:
        """The most recent scans first.

        ``created_at`` is stored to the second, so two scans made in the same
        second would otherwise come back in an arbitrary order and "the scan
        before this one" could turn out to be the newer one. ``rowid`` breaks
        that tie in insertion order.
        """
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT s.*, COUNT(f.id) AS finding_count
                FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
                GROUP BY s.id
                ORDER BY s.created_at DESC, s.rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            severity_rows = self._connection.execute(
                """
                SELECT scan_id, severity, COUNT(*) AS total
                FROM findings GROUP BY scan_id, severity
                """
            ).fetchall()
            rule_rows = self._connection.execute(
                """
                SELECT scan_id, rule, COUNT(*) AS total
                FROM findings GROUP BY scan_id, rule
                """
            ).fetchall()
        counts_by_scan: dict[str, dict[str, int]] = {}
        for row in severity_rows:
            counts_by_scan.setdefault(row["scan_id"], {})[row["severity"]] = row["total"]
        rules_by_scan: dict[str, dict[str, int]] = {}
        for row in rule_rows:
            rules_by_scan.setdefault(row["scan_id"], {})[row["rule"]] = row["total"]
        return [
            {
                "id": row["id"],
                "source": row["source"],
                "status": row["status"],
                "verdict": row["verdict"],
                "created_at": row["created_at"],
                "finding_count": row["finding_count"],
                "counts": _counts(counts_by_scan.get(row["id"], {})),
                "rules": rules_by_scan.get(row["id"], {}),
            }
            for row in rows
        ]

    def most_common_problems(self, limit: int = 5, scans: int = 200) -> list[dict[str, object]]:
        """The rules that produced the most findings over the recent scans.

        The History screen shows this so a reader can see which problem keeps
        coming back. Only rule names and counts are returned; no snippet, file
        or line is read.
        """
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT f.rule AS rule, f.scanner AS scanner, f.severity AS severity,
                       COUNT(*) AS total, COUNT(DISTINCT f.scan_id) AS scans
                FROM findings f
                WHERE f.scan_id IN (
                    SELECT id FROM scans
                    ORDER BY created_at DESC, rowid DESC LIMIT ?
                )
                GROUP BY f.rule, f.scanner, f.severity
                ORDER BY total DESC, rule ASC
                LIMIT ?
                """,
                (scans, limit),
            ).fetchall()
        return [
            {
                "rule": row["rule"],
                "scanner": row["scanner"],
                "severity": row["severity"],
                "total": row["total"],
                "scans": row["scans"],
            }
            for row in rows
        ]

    def get_finding(self, finding_id: str) -> dict[str, object] | None:
        """One finding by id, holding only the masked snippet.

        The explainer reads a stored finding instead of anything a client
        sends. No raw value is held in this table.
        """
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "scanner": row["scanner"],
            "rule": row["rule"],
            "severity": row["severity"],
            "file": row["file"],
            "line": row["line"],
            "masked_snippet": row["masked_snippet"],
            "fingerprint": row["fingerprint"],
            "subject": row["subject"],
            "file_kind": classify_path(row["file"]),
        }


def _counts(found: dict[str, int]) -> dict[str, int]:
    """A full severity count, so a reader never sees a missing severity."""
    return {
        severity: int(found.get(severity, 0))
        for severity in ("critical", "high", "medium", "low")
    }


def _scan_dict(row: sqlite3.Row, finding_rows: list[sqlite3.Row]) -> dict[str, object]:
    found: dict[str, int] = {}
    findings: list[dict[str, object]] = []
    for item in finding_rows:
        severity = item["severity"]
        found[severity] = found.get(severity, 0) + 1
        findings.append(
            {
                "id": item["id"],
                "scanner": item["scanner"],
                "rule": item["rule"],
                "severity": severity,
                "file": item["file"],
                "line": item["line"],
                "masked_snippet": item["masked_snippet"],
                "fingerprint": item["fingerprint"],
                "subject": item["subject"],
                # A hint shown beside the finding: "test", "example" or
                # "source". It never hides a finding or changes its severity.
                "file_kind": classify_path(item["file"]),
            }
        )
    return {
        "id": row["id"],
        "source": row["source"],
        "status": row["status"],
        "verdict": row["verdict"],
        "created_at": row["created_at"],
        "scanner_states": json.loads(row["scanner_states"]),
        "scanner_failures": json.loads(row["scanner_failures"] or "{}"),
        # True when a scanner did not finish, so the report can say the results
        # are incomplete next to the verdict.
        "incomplete": any(
            str(state) != ScannerState.OK.value
            for state in json.loads(row["scanner_states"]).values()
        ),
        "skipped_files": row["skipped_files"],
        "notes": json.loads(row["notes"]),
        "counts": _counts(found),
        "findings": findings,
        # The scan this one was produced from by rescanning with fixes applied.
        # Empty for a scan the reader started themselves.
        "parent_scan_id": row["parent_scan_id"],
        # What this scan actually looked at. The comparison needs it to tell a
        # real fix from a finding that vanished because nothing read its file.
        "coverage": json.loads(row["coverage"] or "{}"),
    }


def severity_from_text(value: str) -> Severity:
    return Severity(value)


def scanner_from_text(value: str) -> ScannerName:
    return ScannerName(value)
