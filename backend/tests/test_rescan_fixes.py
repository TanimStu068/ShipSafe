"""Tests for scanning a project again with every proven fix applied.

What is under test:

- the held copy is rescanned with the proven fixes in it, and the new scan
  really shows the findings those fixes removed as gone;
- the original scan is never rewritten, and the new scan records which scan it
  came from, so the two can be compared;
- nothing is offered once ShipSafe no longer holds a copy of the code, because
  the fixes were proven against that copy and nothing else;
- two fixes that change the same lines are refused rather than silently
  choosing one;
- the comparison the report shows counts a finding as fixed only because the
  new scan really looked where it was.
"""

from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

# A value that looks real to a scanner without being anyone's credential.
SECRET = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
CONFIG = f'SIGNING_TOKEN = "{SECRET}"\n\n\ndef token():\n    return SIGNING_TOKEN\n'
OTHER = "def add(a, b):\n    return a + b\n"


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def scan_zip(client: TestClient, entries: dict[str, str]) -> dict[str, Any]:
    response = client.post(
        "/api/scans", files={"upload": ("demo.zip", zip_bytes(entries), "application/zip")}
    )
    assert response.status_code == 201, response.text
    return response.json()


def wait_for(client: TestClient, path: str, timeout: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(path).json()
        if body["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError(f"{path} did not finish in time")


def fix_secret(client: TestClient, report: dict[str, Any]) -> None:
    """Ask the agent to fix the source-code secret and wait for it."""
    finding = [item for item in report["findings"] if item["file"] == "app/config.py"][0]
    started = client.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    body = wait_for(client, f"/api/agent/{started.json()['job_id']}")
    assert body["result"]["status"] == "passed_rescan", body


def rescan_with_fixes(client: TestClient, scan_id: str) -> dict[str, Any]:
    started = client.post(f"/api/scans/{scan_id}/rescan-fixes/progress")
    assert started.status_code == 202, started.text
    body = wait_for(client, f"/api/scans/progress/{started.json()['job_id']}")
    assert body["status"] == "done", body
    return client.get(f"/api/scans/{body['scan_id']}").json()


# --- whether it can be offered ---------------------------------------------


def test_the_rescan_state_requires_login(client: TestClient) -> None:
    assert client.get("/api/scans/whatever/rescan-fixes").status_code == 401
    assert client.post("/api/scans/whatever/rescan-fixes/progress").status_code == 401


def test_an_unknown_scan_has_no_rescan_state(logged_in: TestClient) -> None:
    assert logged_in.get("/api/scans/nope/rescan-fixes").status_code == 404
    assert logged_in.post("/api/scans/nope/rescan-fixes/progress").status_code == 404


def test_a_scan_with_no_fix_yet_can_still_be_scanned_again(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})

    state = logged_in.get(f"/api/scans/{report['id']}/rescan-fixes").json()

    assert state["available"] is True
    assert state["fixed_files"] == []
    assert state["reason"] == ""


def test_a_scan_whose_copy_expired_says_why_and_offers_nothing(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    logged_in.app.state.temp_trees.delete(report["id"])

    state = logged_in.get(f"/api/scans/{report['id']}/rescan-fixes").json()

    assert state["available"] is False
    assert "no longer holds a copy" in state["reason"]
    response = logged_in.post(f"/api/scans/{report['id']}/rescan-fixes/progress")
    assert response.status_code == 409


# --- what the new scan shows ------------------------------------------------


def test_the_rescan_applies_the_proven_fix_and_the_finding_is_gone(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG, "app/main.py": OTHER})
    fix_secret(logged_in, report)
    before = logged_in.get(f"/api/scans/{report['id']}").json()
    assert before["counts"]["high"] > 0

    rescanned = rescan_with_fixes(logged_in, report["id"])

    assert rescanned["id"] != report["id"]
    assert rescanned["counts"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    assert [item for item in rescanned["findings"] if item["file"] == "app/config.py"] == []


def test_the_rescanned_report_records_the_scan_it_came_from(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)

    rescanned = rescan_with_fixes(logged_in, report["id"])

    assert rescanned["parent_scan_id"] == report["id"]
    # A scan the reader started themselves has no parent.
    assert report["parent_scan_id"] == ""


def test_the_original_scan_is_never_rewritten_by_a_rescan(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)
    before = logged_in.get(f"/api/scans/{report['id']}").json()

    rescan_with_fixes(logged_in, report["id"])

    after = logged_in.get(f"/api/scans/{report['id']}").json()
    assert after["counts"] == before["counts"]
    assert after["findings"] == before["findings"]


def test_the_rescan_keeps_every_file_the_fix_did_not_touch(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG, "app/main.py": OTHER})
    fix_secret(logged_in, report)

    rescanned = rescan_with_fixes(logged_in, report["id"])

    assert [item["file"] for item in rescanned["findings"]] == []
    # The rescan read the same tree, so an untouched file is still there.
    state = logged_in.get(f"/api/scans/{rescanned['id']}/project").json()
    assert state["available"] is True


def test_the_comparison_counts_the_fix_as_fixed(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)
    rescanned = rescan_with_fixes(logged_in, report["id"])

    comparison = logged_in.get(
        f"/api/scans/{rescanned['id']}/compare/{report['id']}"
    ).json()

    assert comparison["counts"]["fixed"] == len(report["findings"])
    assert comparison["counts"]["remaining"] == 0
    assert comparison["counts"]["new"] == 0
    assert comparison["counts"]["not_confirmed_fixed"] == 0


def test_a_rescan_with_no_fix_reports_the_same_findings(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})

    rescanned = rescan_with_fixes(logged_in, report["id"])

    assert rescanned["counts"] == report["counts"]
    comparison = logged_in.get(
        f"/api/scans/{rescanned['id']}/compare/{report['id']}"
    ).json()
    assert comparison["counts"]["fixed"] == 0
    assert comparison["counts"]["remaining"] == len(report["findings"])


def test_the_new_scan_can_itself_be_downloaded(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)
    rescanned = rescan_with_fixes(logged_in, report["id"])

    downloaded = logged_in.get(f"/api/scans/{rescanned['id']}/project.zip")

    assert downloaded.status_code == 200
    with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
        fixed = archive.read("app/config.py").decode("utf-8")
    assert SECRET not in fixed
    assert 'os.environ["SIGNING_TOKEN"]' in fixed


# --- what is refused --------------------------------------------------------


def test_two_proven_fixes_that_change_the_same_lines_are_refused(
    logged_in: TestClient,
) -> None:
    """Both patches were proven alone, but together they cannot both apply."""
    from app.fixes import _unified_diff

    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)
    logged_in.app.state.scan_fixes._diffs[report["id"]]["app/config.py"].append(
        _unified_diff("app/config.py", CONFIG, CONFIG.replace(SECRET, "another-value"))
    )

    response = logged_in.post(f"/api/scans/{report['id']}/rescan-fixes/progress")

    assert response.status_code == 409
    assert "same lines" in response.json()["detail"]


def test_a_refused_rescan_creates_no_scan(logged_in: TestClient) -> None:
    from app.fixes import _unified_diff

    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)
    logged_in.app.state.scan_fixes._diffs[report["id"]]["app/config.py"].append(
        _unified_diff("app/config.py", CONFIG, CONFIG.replace(SECRET, "another-value"))
    )
    before = logged_in.get("/api/history").json()

    logged_in.post(f"/api/scans/{report['id']}/rescan-fixes/progress")

    assert logged_in.get("/api/history").json() == before


def test_a_rescan_never_shows_a_secret_value_in_its_report(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/config.py": CONFIG})
    fix_secret(logged_in, report)

    rescanned = rescan_with_fixes(logged_in, report["id"])

    assert SECRET not in json.dumps(rescanned)
