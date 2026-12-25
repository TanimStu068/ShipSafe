"""Tests for the comparison: fixed, remaining, new, and not confirmed fixed.

The rule that matters most is the last line of the prompt:

    A finding that disappears because a file was skipped or a scanner failed
    must not count as fixed.

Every test below is about that, or about fingerprints surviving a line moving.
"""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.compare import (
    REASON_FILE_NOT_CHECKED,
    REASON_FILE_NOT_TEXT,
    REASON_FILE_SKIPPED,
    REASON_LOOKUP_NOT_DONE,
    REASON_MANIFEST_NOT_READ,
    REASON_NO_COVERAGE,
    REASON_SCANNER_FAILED,
    compare_scans,
)
from app.models import ScanCoverage, ScannerCoverage, subject_key

RISKY = (
    "import subprocess\n"
    "\n"
    "\n"
    "def export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def upload(client: TestClient, data: bytes, name: str = "demo.zip"):
    return client.post(
        "/api/scans", files={"upload": (name, data, "application/zip")}
    )


def scan(client: TestClient, entries: dict[str, str]) -> dict[str, Any]:
    response = upload(client, zip_bytes(entries))
    assert response.status_code == 201, response.text
    return response.json()


def finding(
    rule: str = "python-subprocess-shell-true",
    scanner: str = "risky_code",
    file: str = "app/report.py",
    line: int = 5,
    fingerprint: str = "fp-1",
    severity: str = "high",
    subject: str = "",
) -> dict[str, Any]:
    return {
        "id": f"id-{fingerprint}",
        "scanner": scanner,
        "rule": rule,
        "severity": severity,
        "file": file,
        "line": line,
        "masked_snippet": "snippet",
        "fingerprint": fingerprint,
        "subject": subject,
    }


def coverage(
    checked_files: set[str] | None = None,
    unchecked_files: set[str] | None = None,
    tree_paths: set[str] | None = None,
    skipped_paths: set[str] | None = None,
    scanner: str = "risky_code",
    known_subjects: set[str] | None = None,
    checked_subjects: set[str] | None = None,
) -> dict[str, Any]:
    return ScanCoverage(
        tree_paths=tree_paths if tree_paths is not None else {"app/report.py"},
        skipped_paths=skipped_paths or set(),
        scanners={
            scanner: ScannerCoverage(
                checked_files=checked_files if checked_files is not None else {"app/report.py"},
                unchecked_files=unchecked_files or set(),
                known_subjects=known_subjects or set(),
                checked_subjects=checked_subjects or set(),
            )
        },
    ).as_dict()


def scan_record(
    findings: list[dict[str, Any]],
    scanner_states: dict[str, str] | None = None,
    cov: dict[str, Any] | None = None,
    scan_id: str = "scan",
    skipped_files: int = 0,
    scanner: str = "risky_code",
) -> dict[str, Any]:
    return {
        "id": scan_id,
        "verdict": "Do not ship",
        "scanner_states": scanner_states or {scanner: "ok"},
        "skipped_files": skipped_files,
        "findings": findings,
        "coverage": cov if cov is not None else coverage(),
    }


# --- The four buckets ------------------------------------------------------


def test_a_finding_in_both_scans_remains() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record([finding(line=9)], scan_id="new")
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.remaining] == ["fp-1"]
    assert result.fixed == []
    assert result.new == []
    assert result.unconfirmed == []


def test_a_finding_that_is_gone_and_was_checked_is_fixed() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record([], scan_id="new")
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.fixed] == ["fp-1"]
    assert result.unconfirmed == []


def test_a_finding_the_old_scan_never_had_is_new() -> None:
    old = scan_record([], scan_id="old")
    new = scan_record([finding(fingerprint="fp-new")], scan_id="new")
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.new] == ["fp-new"]


def test_the_result_is_ordered_worst_first() -> None:
    old = scan_record([], scan_id="old")
    new = scan_record(
        [
            finding(rule="low-rule", severity="low", fingerprint="a"),
            finding(rule="high-rule", severity="high", fingerprint="b"),
            finding(rule="medium-rule", severity="medium", fingerprint="c"),
        ],
        scan_id="new",
    )
    result = compare_scans(old, new)
    assert [item.severity for item in result.new] == ["high", "medium", "low"]


def test_the_counts_are_reported() -> None:
    old = scan_record([finding(fingerprint="gone"), finding(fingerprint="stay")], scan_id="old")
    new = scan_record(
        [finding(fingerprint="stay"), finding(fingerprint="fresh")], scan_id="new"
    )
    counts = compare_scans(old, new).as_dict()["counts"]
    assert counts == {"fixed": 1, "remaining": 1, "new": 1, "not_confirmed_fixed": 0}


# --- Fingerprints survive lines moving -------------------------------------


def test_a_line_move_is_remaining_not_fixed_and_new() -> None:
    # Same code, five blank lines added above it. The finding moves from line 5
    # to line 10, and the fingerprint must not change.
    old = scan_record([finding(line=5)], scan_id="old")
    new = scan_record([finding(line=10)], scan_id="new")
    result = compare_scans(old, new)
    assert len(result.remaining) == 1
    assert result.remaining[0].line == 10
    assert result.fixed == []
    assert result.new == []


def test_the_scan_itself_keeps_the_fingerprint_when_a_line_moves(logged_in: TestClient) -> None:
    before = scan(logged_in, {"app/report.py": RISKY})
    shifted = scan(logged_in, {"app/report.py": "# a note\n" * 5 + RISKY})

    old = [item for item in before["findings"] if item["scanner"] == "risky_code"]
    new = [item for item in shifted["findings"] if item["scanner"] == "risky_code"]
    assert len(old) == 1 and len(new) == 1
    assert old[0]["fingerprint"] == new[0]["fingerprint"]
    assert old[0]["line"] != new[0]["line"]

    body = logged_in.get(
        f"/api/scans/{shifted['id']}/compare/{before['id']}"
    ).json()
    assert body["counts"]["remaining"] == 1
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["new"] == 0


def test_two_identical_lines_are_two_findings(logged_in: TestClient) -> None:
    doubled = RISKY + "\n\n" + RISKY.replace("def export", "def export2")
    old = scan(logged_in, {"app/report.py": doubled})
    risky = [item for item in old["findings"] if item["scanner"] == "risky_code"]
    assert len(risky) == 2

    # The fingerprints may be equal, so the comparison must treat them as two.
    half = RISKY.replace("def export", "def export2")
    new = scan(logged_in, {"app/report.py": RISKY + "\n\n" + "def other():\n    return 1\n"})
    body = logged_in.get(f"/api/scans/{new['id']}/compare/{old['id']}").json()
    # One of the two is still there, so exactly one remains and one is fixed.
    assert body["counts"]["remaining"] == 1
    assert body["counts"]["fixed"] == 1


# --- A disappearance that is not a fix -------------------------------------


def test_a_failed_scanner_never_confirms_a_fix() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [],
        scanner_states={"risky_code": "failed"},
        cov=coverage(checked_files=set()),
        scan_id="new",
    )
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_SCANNER_FAILED]


def test_a_skipped_file_never_confirms_a_fix() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [],
        cov=coverage(
            checked_files=set(),
            tree_paths=set(),
            skipped_paths={"app/report.py"},
        ),
        scan_id="new",
        skipped_files=1,
    )
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_FILE_SKIPPED]


def test_a_file_that_was_not_parsed_never_confirms_a_fix() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [],
        cov=coverage(checked_files=set(), unchecked_files={"app/report.py"}),
        scan_id="new",
    )
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_FILE_NOT_CHECKED]


def test_a_manifest_that_could_not_be_read_never_confirms_a_fix() -> None:
    old = scan_record(
        [finding(rule="package-not-found", scanner="packages", file="package.json", subject="left-pad")],
        scan_id="old",
        scanner="packages",
    )
    new = scan_record(
        [],
        cov=coverage(
            checked_files=set(),
            unchecked_files={"package.json"},
            tree_paths={"package.json"},
            scanner="packages",
        ),
        scan_id="new",
        scanner="packages",
    )
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_MANIFEST_NOT_READ]


def test_a_lookup_that_did_not_happen_never_confirms_a_fix() -> None:
    key = subject_key("requirements.txt", "requests")
    old = scan_record(
        [
            finding(
                rule="known-vulnerability",
                scanner="vulnerabilities",
                file="requirements.txt",
                subject="requests",
            )
        ],
        scan_id="old",
        scanner="vulnerabilities",
    )
    new = scan_record(
        [],
        cov=coverage(
            checked_files={"requirements.txt"},
            tree_paths={"requirements.txt"},
            scanner="vulnerabilities",
            known_subjects={key},
            checked_subjects=set(),
        ),
        scan_id="new",
        scanner="vulnerabilities",
    )
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_LOOKUP_NOT_DONE]


def test_a_scan_without_coverage_never_confirms_a_fix() -> None:
    old = scan_record([finding()], scan_id="old")
    new = {
        "id": "new",
        "verdict": "Do not ship",
        "scanner_states": {"risky_code": "ok"},
        "skipped_files": 0,
        "findings": [],
    }
    result = compare_scans(old, new)
    assert result.fixed == []
    assert [item.reason for item in result.unconfirmed] == [REASON_NO_COVERAGE]


def test_a_dependency_removed_from_a_read_manifest_is_fixed() -> None:
    key = subject_key("requirements.txt", "requests")
    old = scan_record(
        [
            finding(
                rule="known-vulnerability",
                scanner="vulnerabilities",
                file="requirements.txt",
                subject="requests",
            )
        ],
        scan_id="old",
        scanner="vulnerabilities",
    )
    new = scan_record(
        [],
        cov=coverage(
            checked_files={"requirements.txt"},
            tree_paths={"requirements.txt"},
            scanner="vulnerabilities",
            known_subjects=set(),
            checked_subjects=set(),
        ),
        scan_id="new",
        scanner="vulnerabilities",
    )
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.fixed] == ["fp-1"]
    assert result.unconfirmed == []


def test_a_dependency_still_looked_up_without_a_finding_is_fixed() -> None:
    key = subject_key("requirements.txt", "requests")
    old = scan_record(
        [
            finding(
                rule="known-vulnerability",
                scanner="vulnerabilities",
                file="requirements.txt",
                subject="requests",
            )
        ],
        scan_id="old",
        scanner="vulnerabilities",
    )
    new = scan_record(
        [],
        cov=coverage(
            checked_files={"requirements.txt"},
            tree_paths={"requirements.txt"},
            scanner="vulnerabilities",
            known_subjects={key},
            checked_subjects={key},
        ),
        scan_id="new",
        scanner="vulnerabilities",
    )
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.fixed] == ["fp-1"]


def test_a_file_that_was_deleted_is_fixed() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [],
        cov=coverage(checked_files=set(), tree_paths=set()),
        scan_id="new",
    )
    result = compare_scans(old, new)
    assert [item.fingerprint for item in result.fixed] == ["fp-1"]


def test_an_unconfirmed_finding_carries_a_reason_in_plain_words() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [], scanner_states={"risky_code": "failed"}, cov=coverage(checked_files=set()), scan_id="new"
    )
    body = compare_scans(old, new).as_dict()
    item = body["not_confirmed_fixed"][0]
    assert item["reason"] == REASON_SCANNER_FAILED
    assert "did not finish" in item["reason_text"]
    assert body["notes"]


def test_an_unconfirmed_finding_is_never_described_as_fixed() -> None:
    old = scan_record([finding()], scan_id="old")
    new = scan_record(
        [], scanner_states={"risky_code": "failed"}, cov=coverage(checked_files=set()), scan_id="new"
    )
    body = compare_scans(old, new).as_dict()
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["not_confirmed_fixed"] == 1
    assert body["fixed"] == []


# --- End to end through the API --------------------------------------------


def test_compare_needs_a_session(client: TestClient) -> None:
    assert client.get("/api/scans/a/compare/b").status_code == 401


def test_compare_with_an_unknown_scan_is_404(logged_in: TestClient) -> None:
    report = scan(logged_in, {"app/report.py": RISKY})
    assert logged_in.get(f"/api/scans/{report['id']}/compare/nope").status_code == 404
    assert logged_in.get(f"/api/scans/nope/compare/{report['id']}").status_code == 404


def test_comparing_a_scan_with_itself_is_refused(logged_in: TestClient) -> None:
    report = scan(logged_in, {"app/report.py": RISKY})
    response = logged_in.get(f"/api/scans/{report['id']}/compare/{report['id']}")
    assert response.status_code == 400


def test_a_real_fix_shows_as_fixed(logged_in: TestClient) -> None:
    before = scan(logged_in, {"app/report.py": RISKY})
    after = scan(
        logged_in,
        {
            "app/report.py": (
                "import subprocess\n"
                "\n"
                "\n"
                "def export(filename):\n"
                "    return subprocess.check_output([\"tar\", filename])\n"
            )
        },
    )
    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert body["counts"]["fixed"] == 1
    assert body["counts"]["remaining"] == 0
    assert body["counts"]["not_confirmed_fixed"] == 0
    assert body["fixed"][0]["rule"] == "python-subprocess-shell-true"


def test_an_unparseable_rescan_does_not_report_a_fix(logged_in: TestClient) -> None:
    good = (
        "const cp = require('child_process');\n"
        "\n"
        "function run(f) {\n"
        "  return cp.exec('tar ' + f);\n"
        "}\n"
    )
    before = scan(logged_in, {"app/report.js": good})
    assert before["scanner_states"]["risky_code"] == "ok"
    assert [item["rule"] for item in before["findings"]] == ["js-shell-command"]

    # The same risky line, in a file that no longer parses. The finding is gone
    # from the new scan only because the file could not be read.
    broken = "function ( {\n" + good
    after = scan(logged_in, {"app/report.js": broken})
    assert after["scanner_states"]["risky_code"] == "failed"
    assert after["findings"] == []

    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["not_confirmed_fixed"] == 1
    assert body["not_confirmed_fixed"][0]["reason"] == REASON_SCANNER_FAILED


def test_a_secret_on_an_over_long_line_does_not_report_a_fix(logged_in: TestClient) -> None:
    key = "AKIA" + "ZXCVBNMASDFGHJKL"
    short = f'AWS_KEY = "{key}"\n'
    before = scan(logged_in, {"app/config.py": short})
    assert any(item["rule"] == "aws-access-key-id" for item in before["findings"])

    # The same secret, on a line the secrets scanner will not read.
    after = scan(logged_in, {"app/config.py": f'AWS_KEY = "{key}"  ' + "x" * 5000 + "\n"})
    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["not_confirmed_fixed"] == 1
    assert body["not_confirmed_fixed"][0]["reason"] == REASON_FILE_NOT_CHECKED


def test_a_file_the_intake_refused_never_reports_a_fix(logged_in: TestClient) -> None:
    before = scan(logged_in, {"app/report.py": RISKY})
    assert any(item["rule"] == "python-subprocess-shell-true" for item in before["findings"])

    # The same file, plus an entry the intake refuses to read. The risky file is
    # still read, so the finding is still there.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app/report.py", RISKY)
        archive.writestr("app/big.py", "x = 1\n" + "# pad\n" * 300_000)
    after = upload(logged_in, buffer.getvalue()).json()
    assert after["skipped_files"] == 1

    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["remaining"] == 1


def test_a_file_that_is_no_longer_text_is_not_fixed(logged_in: TestClient) -> None:
    key = "AKIA" + "ZXCVBNMASDFGHJKL"
    before = scan(logged_in, {"app/config.py": f'AWS_KEY = "{key}"\n'})
    assert any(item["rule"] == "aws-access-key-id" for item in before["findings"])

    # The same file, now with a null byte, so no scanner can read it and the
    # secrets scanner never sees the line. It is not a skipped text file: it is
    # not text at all, so the scan stays complete.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app/config.py", 'AWS_KEY = "' + key + '"' + "\n" + "\x00\x01binary\n")
    after = upload(logged_in, buffer.getvalue()).json()
    assert after["skipped_files"] == 0
    assert after["findings"] == []

    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert body["counts"]["fixed"] == 0
    assert body["counts"]["not_confirmed_fixed"] == 1
    assert body["not_confirmed_fixed"][0]["reason"] == REASON_FILE_NOT_TEXT


def test_the_comparison_carries_no_secret(logged_in: TestClient) -> None:
    key = "AKIA" + "ZXCVBNMASDFGHJKL"
    before = scan(logged_in, {"app/config.py": f'AWS_KEY = "{key}"\n'})
    after = scan(logged_in, {"app/config.py": "AWS_KEY = \"\"\n"})
    body = logged_in.get(f"/api/scans/{after['id']}/compare/{before['id']}").json()
    assert key not in str(body)
    assert "masked_snippet" not in str(body)


# --- Rescan ----------------------------------------------------------------


def test_rescan_needs_a_session(client: TestClient) -> None:
    assert client.post("/api/scans/whatever/rescan").status_code == 401


def test_rescan_of_an_unknown_scan_is_404(logged_in: TestClient) -> None:
    assert logged_in.post("/api/scans/nope/rescan").status_code == 404


def test_a_zip_scan_cannot_be_rescanned(logged_in: TestClient) -> None:
    report = scan(logged_in, {"app/report.py": RISKY})
    response = logged_in.post(f"/api/scans/{report['id']}/rescan")
    assert response.status_code == 409
    assert "uploaded ZIP" in response.json()["detail"]


def test_a_zip_scan_cannot_be_rescanned_with_progress(logged_in: TestClient) -> None:
    report = scan(logged_in, {"app/report.py": RISKY})
    assert logged_in.post(f"/api/scans/{report['id']}/rescan/progress").status_code == 409


@pytest.mark.parametrize("path", ["/api/scans/{}/rescan", "/api/scans/{}/rescan/progress"])
def test_rescan_never_reads_a_url_from_the_request(logged_in: TestClient, path: str) -> None:
    report = scan(logged_in, {"app/report.py": RISKY})
    # A url parameter is ignored: the source comes from the stored scan.
    response = logged_in.post(
        path.format(report["id"]), params={"url": "https://github.com/other/repo"}
    )
    assert response.status_code == 409
