"""End-to-end tests for the scan process the Progress screen follows.

Four journeys, each driven through the real HTTP endpoints:

- a **demo scan** of ShipSafe's own generated app;
- a **ZIP upload**;
- a **failed clone**, covering the messages a reader needs and the two ways out;
- a **very fast scan**, whose whole job must finish and be reported correctly.

No test touches the network. The clone is replaced by a stand-in that answers
the way git does, so the fallback, the messages and the cleanup are exercised
without reaching GitHub.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import fetch as fetch_module
from app.fetch import IntakeError
from app.progress import JOB_DONE, JOB_FAILED, SCANNER_FINISHED, STAGE_ORDER
from registries_support import RecordingTransport, not_found_route
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from app.scan import run_scanners


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def offline_run_scanners(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the scanners with recorded registries, so no test calls out."""
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)

    def run(tree, on_scanner=None, **kwargs):
        return run_scanners(
            tree,
            npm=NpmRegistry(transport=transport, cache=TimedCache()),
            pypi=PyPiRegistry(transport=transport, cache=TimedCache()),
            osv=OsvClient(transport=transport, cache=TimedCache()),
            on_scanner=on_scanner,
        )

    from app import main as main_module

    monkeypatch.setattr(main_module, "run_scanners", run)


def wait_for_job(client: TestClient, job_id: str, timeout: float = 30.0) -> dict:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/progress/{job_id}").json()
        if body["status"] != "running":
            return body
        time.sleep(0.02)
    raise AssertionError("the scan job did not finish in time")


def fake_git(reply):
    """A stand-in for git that answers ``(code, stderr)`` for every command."""
    calls: list[list[str]] = []

    def run(command, environment, cwd, timeout):
        calls.append(command)
        return reply(command)

    return run, calls


# --- A demo scan -----------------------------------------------------------


def test_a_demo_scan_stores_a_planted_report(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The demo app is generated, read and scanned, and its flaws are labelled.

    The demo route answers with the finished report rather than a job, so this
    checks the report itself and that nothing in the generated app was skipped.
    """
    offline_run_scanners(monkeypatch)
    response = logged_in.post("/api/scans/demo")
    assert response.status_code == 201, response.text
    body = response.json()

    assert body["source"].startswith("demo:")
    assert body["verdict"] == "Do not ship"
    assert body["findings"]
    assert body["skipped_files"] == 0
    assert any("planted on purpose" in note for note in body["notes"])
    # Every scanner settled, so the verdict comes from the findings alone.
    assert set(body["scanner_states"].values()) <= {"ok", "failed"}
    assert body["scanner_states"]["secrets"] == "ok"


def test_the_generated_demo_tree_reads_completely() -> None:
    """Nothing in ShipSafe's own demo app is skipped or unreadable."""
    from app.demo import generate_demo_tree

    tree = generate_demo_tree()
    assert tree.files
    assert tree.skipped_files == 0
    assert tree.binary_files == 0


# --- A ZIP upload ----------------------------------------------------------


def test_a_zip_upload_job_reads_the_files_and_reports_the_real_count(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    offline_run_scanners(monkeypatch)
    data = zip_bytes(
        {
            "app/main.py": "def add(a, b):\n    return a + b\n",
            "app/util.py": "VALUE = 1\n",
            "README.md": "# demo\n",
        }
    )
    started = logged_in.post(
        "/api/scans/progress", files={"upload": ("code.zip", data, "application/zip")}
    )
    assert started.status_code == 202, started.text
    finished = wait_for_job(logged_in, started.json()["job_id"])

    assert finished["status"] == JOB_DONE
    # An upload is already in memory: nothing to connect to or download.
    assert finished["stages"]["connect"]["state"] == "done"
    assert finished["stages"]["fetch"]["detail"] == "upload"
    # The count is the real number of files that were read.
    assert finished["stages"]["read"]["detail"] == "3"
    assert finished["stages"]["report"]["state"] == "done"

    report = logged_in.get(f"/api/scans/{finished['scan_id']}").json()
    assert report["source"] == "zip"
    assert report["skipped_files"] == 0


def test_an_upload_that_is_not_a_zip_is_refused_before_a_job_exists(
    logged_in: TestClient,
) -> None:
    response = logged_in.post(
        "/api/scans/progress", files={"upload": ("bad.zip", b"not a zip", "application/zip")}
    )
    assert response.status_code == 400
    assert "job_id" not in response.json()


# --- A failed clone --------------------------------------------------------


def test_a_missing_repository_fails_with_a_clear_message_and_its_stage(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, _ = fake_git(lambda command: (128, "fatal: repository 'https://x' not found"))
    monkeypatch.setattr(fetch_module, "_run_command", run)

    started = logged_in.post(
        "/api/scans/progress", params={"url": "https://github.com/owner/missing"}
    )
    assert started.status_code == 202
    finished = wait_for_job(logged_in, started.json()["job_id"])

    assert finished["status"] == JOB_FAILED
    assert finished["reason"] == "repo_not_found"
    assert "does not exist or is not public" in finished["detail"]
    # The step that failed is marked, so the screen can show it in red.
    assert finished["stages"]["connect"]["state"] == "failed"
    assert finished["scan_id"] is None


def test_a_clone_timeout_falls_back_to_the_github_zip(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow clone is retried as a ZIP download, not reported as a failure."""
    offline_run_scanners(monkeypatch)
    data = zip_bytes({"repo-main/app.py": "x = 1\n"})

    def run(command, environment, cwd, timeout):
        if "ls-remote" in command:
            return 0, ""
        raise fetch_module._CommandTimeout

    monkeypatch.setattr(fetch_module, "_run_command", run)
    monkeypatch.setattr(fetch_module, "_download_zip", lambda slug: data)

    started = logged_in.post(
        "/api/scans/progress", params={"url": "https://github.com/owner/slow"}
    )
    finished = wait_for_job(logged_in, started.json()["job_id"])

    assert finished["status"] == JOB_DONE
    assert finished["stages"]["fetch"]["detail"] == "zip"
    report = logged_in.get(f"/api/scans/{finished['scan_id']}").json()
    # GitHub wraps its ZIP in one folder, which is removed so paths match a clone.
    assert report["source"] == "github:owner/slow"
    assert any("ZIP download was used" in note for note in report["notes"])


def test_a_network_failure_is_reported_with_a_reason(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(command, environment, cwd, timeout):
        if "ls-remote" in command:
            return 128, "fatal: unable to access 'https://x': Could not resolve host: github.com"
        raise AssertionError("the clone must not be attempted once the probe failed")

    monkeypatch.setattr(fetch_module, "_run_command", run)
    monkeypatch.setattr(
        fetch_module,
        "_download_zip",
        lambda slug: (_ for _ in ()).throw(IntakeError("network_failed", "no network")),
    )

    started = logged_in.post(
        "/api/scans/progress", params={"url": "https://github.com/owner/repo"}
    )
    finished = wait_for_job(logged_in, started.json()["job_id"])
    assert finished["status"] == JOB_FAILED
    assert finished["reason"] == "network_failed"


def test_a_failed_clone_leaves_no_directory_behind(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    created: list[str] = []
    real_mkdtemp = fetch_module.tempfile.mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    monkeypatch.setattr(fetch_module.tempfile, "mkdtemp", tracking_mkdtemp)
    run, _ = fake_git(lambda command: (128, "fatal: repository not found"))
    monkeypatch.setattr(fetch_module, "_run_command", run)

    started = logged_in.post(
        "/api/scans/progress", params={"url": "https://github.com/owner/missing"}
    )
    wait_for_job(logged_in, started.json()["job_id"])

    assert created, "a working directory should have been created"
    for path in created:
        assert not Path(path).exists(), f"left behind: {path}"


def test_a_clone_that_times_out_leaves_no_git_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A timeout kills git's whole process group, not just the parent."""
    import subprocess

    process = subprocess.Popen(
        ["/bin/sh", "-c", "sleep 60"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        fetch_module._kill_group(process)
        assert process.poll() is not None, "the process must be gone"
    finally:
        if process.poll() is None:  # pragma: no cover - safety net
            process.kill()
            process.wait(timeout=5)


def test_the_clone_timeout_is_configurable_and_clamped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.config import (
        CLONE_TIMEOUT_SECONDS,
        MAX_CLONE_TIMEOUT_SECONDS,
        MIN_CLONE_TIMEOUT_SECONDS,
        clone_timeout_seconds,
    )

    monkeypatch.delenv("SHIPSAFE_CLONE_TIMEOUT_SECONDS", raising=False)
    assert clone_timeout_seconds() == CLONE_TIMEOUT_SECONDS

    monkeypatch.setenv("SHIPSAFE_CLONE_TIMEOUT_SECONDS", "45")
    assert clone_timeout_seconds() == 45

    monkeypatch.setenv("SHIPSAFE_CLONE_TIMEOUT_SECONDS", "1")
    assert clone_timeout_seconds() == MIN_CLONE_TIMEOUT_SECONDS

    monkeypatch.setenv("SHIPSAFE_CLONE_TIMEOUT_SECONDS", "99999")
    assert clone_timeout_seconds() == MAX_CLONE_TIMEOUT_SECONDS

    # A typo must not turn the limit off.
    monkeypatch.setenv("SHIPSAFE_CLONE_TIMEOUT_SECONDS", "soon")
    assert clone_timeout_seconds() == CLONE_TIMEOUT_SECONDS


def test_a_clone_never_waits_for_a_password(monkeypatch: pytest.MonkeyPatch) -> None:
    """Git must never stop and ask; a private repository fails instead."""
    environment = fetch_module._git_environment("/tmp")
    assert environment["GIT_TERMINAL_PROMPT"] == "0"
    assert environment["GIT_ASKPASS"] == "/bin/true"
    # Large-file objects are never downloaded.
    assert environment["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert environment["GIT_ALLOW_PROTOCOL"] == "https"


# --- A very fast scan ------------------------------------------------------


def test_a_very_fast_scan_still_reports_every_stage_as_done(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan that finishes between two polls must not look unfinished.

    The job is created before any work starts and the final state is written
    under the same lock, so a reader that arrives late still sees every stage
    settled and a stored scan id.
    """
    offline_run_scanners(monkeypatch)
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("tiny.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    assert started.status_code == 202
    job_id = started.json()["job_id"]

    # Deliberately wait, so the whole scan has finished before the first read.
    import time

    time.sleep(1.0)
    body = logged_in.get(f"/api/scans/progress/{job_id}").json()

    assert body["status"] == JOB_DONE
    assert body["scan_id"]
    assert all(stage["state"] == "done" for stage in body["stages"].values())
    assert body["stages"]["read"]["detail"] == "1"
    assert all(state == SCANNER_FINISHED for state in body["scanners"].values())
    report = logged_in.get(f"/api/scans/{body['scan_id']}").json()
    assert report["verdict"] == "No known issues found"


def test_the_progress_page_never_sits_at_starting(logged_in: TestClient) -> None:
    """The job exists before anything is fetched, so there is always something to follow."""
    started = logged_in.post(
        "/api/scans/progress",
        files={"upload": ("a.zip", zip_bytes({"a.py": "x = 1\n"}), "application/zip")},
    )
    body = started.json()
    assert body["job_id"]
    # The very first answer already carries the full stage list, not an empty one.
    assert tuple(body["stages"]) == STAGE_ORDER
    assert body["status"] in {"running", "done"}
