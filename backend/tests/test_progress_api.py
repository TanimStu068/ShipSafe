"""Tests for the Progress screen's backend: scan jobs and richer history.

The Progress screen needs the four scanners to tick off while a scan runs, so
``POST /api/scans/progress`` starts a scan in a worker thread and
``GET /api/scans/progress/{job_id}`` reports where it is. The History screen
needs severity counts and the most common problems.

These tests use the recorded-registry transport, so no test touches the network.
"""

from __future__ import annotations

import io
import json
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.progress import (
    JOB_DONE,
    JOB_FAILED,
    JOB_RUNNING,
    SCANNER_FAILED,
    SCANNER_FINISHED,
    SCANNER_INCOMPLETE,
    SCANNER_NAMES,
    STAGE_ORDER,
    ScanJobStore,
)

# The settled states a scanner can end in. "finished" means it ran to the end,
# never that the code is free of problems.
SETTLED = {SCANNER_FINISHED, SCANNER_INCOMPLETE, SCANNER_FAILED}


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def wait_for_job(client: TestClient, job_id: str, timeout: float = 30.0) -> dict:
    """Poll until the job leaves the running state."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/progress/{job_id}").json()
        if body["status"] != JOB_RUNNING:
            return body
        time.sleep(0.02)
    raise AssertionError("the scan job did not finish in time")


# --- Job store -------------------------------------------------------------


def test_a_new_job_lists_the_four_scanners_as_waiting() -> None:
    job = ScanJobStore().create()
    assert job.status == JOB_RUNNING
    assert tuple(job.scanners) == SCANNER_NAMES
    assert set(job.scanners.values()) == {"waiting"}
    assert job.scan_id is None


def test_a_job_dict_holds_only_shipsafe_own_fields() -> None:
    store = ScanJobStore()
    job = store.create()
    body = job.as_dict()
    assert set(body) == {
        "job_id",
        "status",
        "scanners",
        "stages",
        "scan_id",
        "detail",
        "reason",
    }
    assert tuple(body["stages"]) == STAGE_ORDER


def test_scanner_state_is_recorded_and_ignored_for_unknown_names() -> None:
    store = ScanJobStore()
    job = store.create()
    store.set_scanner(job.job_id, "secrets", "ok")
    store.set_scanner(job.job_id, "not-a-scanner", "ok")
    assert job.scanners["secrets"] == "ok"
    assert set(job.scanners) == set(SCANNER_NAMES)


def test_finishing_a_job_stores_the_scan_id() -> None:
    store = ScanJobStore()
    job = store.create()
    store.finish(job.job_id, "abc123")
    assert job.status == JOB_DONE
    assert job.scan_id == "abc123"


def test_a_failed_job_keeps_the_given_detail() -> None:
    store = ScanJobStore()
    job = store.create()
    store.fail(job.job_id, "The scan could not be completed.")
    assert job.status == JOB_FAILED
    assert job.detail == "The scan could not be completed."


def test_an_unknown_job_id_is_none() -> None:
    assert ScanJobStore().get("nope") is None


def test_the_job_store_is_bounded() -> None:
    store = ScanJobStore(max_jobs=3)
    ids = [store.create().job_id for _ in range(5)]
    kept = {job_id for job_id in ids if store.get(job_id) is not None}
    assert len(kept) == 3
    # The newest three survive.
    assert kept == set(ids[-3:])


def test_expired_jobs_are_dropped() -> None:
    store = ScanJobStore(ttl_seconds=0)
    first = store.create()
    second = store.create()
    # With a zero time-to-live, creating the next job prunes the earlier ones.
    third = store.create()
    assert store.get(first.job_id) is None
    assert store.get(second.job_id) is None
    assert store.get(third.job_id) is not None


# --- Progress endpoints ----------------------------------------------------


def test_progress_start_requires_login(client: TestClient) -> None:
    response = client.post(
        "/api/scans/progress", files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")}
    )
    assert response.status_code == 401


def test_progress_read_requires_login(client: TestClient) -> None:
    assert client.get("/api/scans/progress/whatever").status_code == 401


def test_progress_start_without_input_is_refused(logged_in: TestClient) -> None:
    response = logged_in.post("/api/scans/progress")
    assert response.status_code == 400


def test_progress_start_refuses_a_bad_url(logged_in: TestClient) -> None:
    response = logged_in.post(
        "/api/scans/progress", params={"url": "https://gitlab.com/owner/repo"}
    )
    assert response.status_code == 400


def test_progress_start_refuses_a_non_zip(logged_in: TestClient) -> None:
    response = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", b"not a zip", "application/zip")},
    )
    assert response.status_code == 400


def test_unknown_job_is_404(logged_in: TestClient) -> None:
    assert logged_in.get("/api/scans/progress/deadbeef").status_code == 404


def test_a_scan_job_ends_done_with_every_scanner_settled(logged_in: TestClient) -> None:
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "import os\nos.system('ls')\n"}), "application/zip")},
    )
    assert started.status_code == 202, started.text
    job_id = started.json()["job_id"]

    finished = wait_for_job(logged_in, job_id)
    assert finished["status"] == JOB_DONE
    assert finished["detail"] is None
    assert set(finished["scanners"]) == set(SCANNER_NAMES)
    assert all(state in SETTLED for state in finished["scanners"].values())
    assert finished["scanners"]["secrets"] == SCANNER_FINISHED
    assert finished["scanners"]["risky_code"] == SCANNER_FINISHED

    report = logged_in.get(f"/api/scans/{finished['scan_id']}").json()
    assert report["verdict"] == "Do not ship"
    assert any(item["scanner"] == "risky_code" for item in report["findings"])


def test_a_job_scanner_order_matches_the_report(logged_in: TestClient) -> None:
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    finished = wait_for_job(logged_in, started.json()["job_id"])
    report = logged_in.get(f"/api/scans/{finished['scan_id']}").json()
    # The stored report says "ok"; the live job says "finished". They describe
    # the same outcome, so a scanner that finished must never read as failed.
    expected = {"ok": SCANNER_FINISHED, "failed": SCANNER_FAILED}
    for name, state in report["scanner_states"].items():
        assert finished["scanners"][name] == expected[state]


def test_a_failing_scanner_still_ends_the_job_done(logged_in: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("SEMGREP_BIN", "/nonexistent/semgrep")
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "import os\nos.system('ls')\n"}), "application/zip")},
    )
    finished = wait_for_job(logged_in, started.json()["job_id"])
    # The scan itself completed; only one scanner inside it failed.
    assert finished["status"] == JOB_DONE
    assert finished["scanners"]["risky_code"] == "failed"
    report = logged_in.get(f"/api/scans/{finished['scan_id']}").json()
    assert report["verdict"] == "Scan incomplete"


def test_a_job_that_cannot_be_stored_fails_with_shipsafe_wording(
    logged_in: TestClient, monkeypatch
) -> None:
    from app import main as main_module

    def explode(*args, **kwargs):
        raise RuntimeError("secret-looking text from the scanned project")

    monkeypatch.setattr(main_module, "_store_scan", explode)
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    finished = wait_for_job(logged_in, started.json()["job_id"])
    assert finished["status"] == JOB_FAILED
    assert finished["detail"] == "The scan could not be completed."
    assert finished["scan_id"] is None


# --- History ---------------------------------------------------------------


def test_history_reports_severity_counts(logged_in: TestClient) -> None:
    logged_in.post(
        "/api/scans",
        files={"upload": ("a.zip", zip_bytes({"a.py": "import os\nos.system('ls')\n"}), "application/zip")},
    )
    entry = logged_in.get("/api/history").json()["scans"][0]
    assert entry["counts"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}
    assert entry["finding_count"] == 1
    assert entry["rules"] == {"python-os-system": 1}


def test_history_counts_are_complete_even_with_no_findings(logged_in: TestClient) -> None:
    logged_in.post(
        "/api/scans",
        files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    entry = logged_in.get("/api/history").json()["scans"][0]
    assert entry["counts"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    assert entry["rules"] == {}


def test_history_lists_the_most_common_problems(logged_in: TestClient) -> None:
    for _ in range(2):
        logged_in.post(
            "/api/scans",
            files={"upload": ("a.zip", zip_bytes({"a.py": "import os\nos.system('ls')\n"}), "application/zip")},
        )
    logged_in.post(
        "/api/scans",
        files={"upload": ("b.zip", zip_bytes({"b.py": "eval('1')\n"}), "application/zip")},
    )
    problems = logged_in.get("/api/history").json()["most_common_problems"]
    assert problems[0]["rule"] == "python-os-system"
    assert problems[0]["total"] == 2
    assert problems[0]["scans"] == 2
    assert problems[0]["scanner"] == "risky_code"
    assert problems[0]["severity"] == "high"
    assert {item["rule"] for item in problems} == {"python-os-system", "python-eval-exec"}


def test_most_common_problems_are_empty_without_scans(logged_in: TestClient) -> None:
    assert logged_in.get("/api/history").json()["most_common_problems"] == []


def test_history_never_returns_a_snippet(logged_in: TestClient) -> None:
    logged_in.post(
        "/api/scans",
        files={"upload": ("a.zip", zip_bytes({"a.py": "import os\nos.system('ls')\n"}), "application/zip")},
    )
    body = logged_in.get("/api/history").json()
    assert "findings" not in body["scans"][0]
    assert "masked_snippet" not in body["scans"][0]
    for problem in body["most_common_problems"]:
        # "title" is ShipSafe's own plain-language wording for the rule.
        assert set(problem) == {
            "rule",
            "title",
            "scanner",
            "severity",
            "total",
            "scans",
        }
        assert problem["title"]
    assert "masked_snippet" not in json.dumps(body)


def test_most_common_problems_never_exceed_the_default_limit(logged_in: TestClient) -> None:
    logged_in.post(
        "/api/scans",
        files={
            "upload": (
                "a.zip",
                zip_bytes({"a.py": "import os\nos.system('ls')\neval('1')\n"}),
                "application/zip",
            )
        },
    )
    problems = logged_in.get("/api/history").json()["most_common_problems"]
    assert 1 <= len(problems) <= 5


def test_most_common_problems_honour_an_explicit_limit() -> None:
    from pathlib import Path
    import tempfile

    from app.db import ScanStore
    from app.models import (
        Finding,
        ScannerName,
        ScannerState,
        Severity,
        Verdict,
        make_fingerprint,
    )

    store = ScanStore(Path(tempfile.mkdtemp()) / "t.db")
    findings = [
        Finding(
            ScannerName.SECRETS,
            f"rule-{index}",
            Severity.HIGH,
            "a.py",
            index + 1,
            "snippet",
            make_fingerprint(ScannerName.SECRETS, f"rule-{index}", "a.py", f"t{index}"),
        )
        for index in range(4)
    ]
    store.create_scan(
        source="zip",
        status="complete",
        verdict=Verdict.DO_NOT_SHIP,
        findings=findings,
        scanner_states={name: ScannerState.OK for name in SCANNER_NAMES},
        skipped_files=0,
        notes=[],
    )
    assert len(store.most_common_problems(limit=2)) == 2
    assert len(store.most_common_problems(limit=10)) == 4


def test_the_progress_callback_never_breaks_a_scan() -> None:
    from app.fetch import SourceFile, SourceTree
    from app.scan import run_scanners

    def explode(name: str, state: str) -> None:
        raise RuntimeError("progress callback failed")

    tree = SourceTree(source="zip", files=[SourceFile("a.py", "x = 1\n")])
    result = run_scanners(tree, on_scanner=explode)
    assert result.scanner_states["secrets"].value == "ok"


def test_the_progress_callback_sees_every_scanner_twice() -> None:
    from app.fetch import SourceFile, SourceTree
    from app.scan import run_scanners

    seen: list[tuple[str, str]] = []
    tree = SourceTree(source="zip", files=[SourceFile("a.py", "x = 1\n")])
    run_scanners(tree, on_scanner=lambda name, state: seen.append((name, state)))
    assert [name for name, _ in seen] == [name for name in SCANNER_NAMES for _ in (0, 1)]
    assert [state for _, state in seen[::2]] == ["running"] * 4
    assert all(state in SETTLED for _, state in seen[1::2])


# --- Bounded concurrency ---------------------------------------------------


def test_scans_running_at_once_are_capped(logged_in: TestClient, monkeypatch) -> None:
    """A logged-in client must not be able to start scans without limit.

    Each background scan holds a thread and can call the network, so the number
    running at once is capped and a further request is refused straight away
    rather than queued.
    """
    import threading

    from app import main as main_module

    started = threading.Event()
    release = threading.Event()

    def slow(*args, **kwargs):
        started.set()
        release.wait(timeout=20)
        raise RuntimeError("stopped on purpose")

    monkeypatch.setattr(main_module, "run_scanners", slow)

    data = zip_bytes({"a.py": "x = 1\n"})
    codes: list[int] = []

    def start() -> None:
        response = logged_in.post(
            "/api/scans/progress",
            files={"upload": ("a.zip", data, "application/zip")},
        )
        codes.append(response.status_code)

    threads = [threading.Thread(target=start) for _ in range(5)]
    for thread in threads:
        thread.start()
    assert started.wait(timeout=20)
    for thread in threads:
        thread.join(timeout=20)
    release.set()

    assert sorted(codes) == [202, 202, 429, 429, 429]


def test_a_refused_scan_does_not_use_up_a_slot(logged_in: TestClient) -> None:
    """A request refused at intake must give its slot back."""
    for _ in range(10):
        refused = logged_in.post(
            "/api/scans/progress", params={"url": "https://gitlab.com/owner/repo"}
        )
        assert refused.status_code == 400
    # The slots are still free, so a real scan is accepted.
    accepted = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    assert accepted.status_code == 202
