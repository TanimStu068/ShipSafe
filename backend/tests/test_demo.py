"""Tests for the "Try a vulnerable app" demo scan.

The demo app is written by ShipSafe's own ``scripts/make_demo.py``, read as
data, and deleted before the scan starts. These checks pin that down:

- the only command run is ShipSafe's own generator, as an argument list with no
  shell, and nothing from the generated app is executed or installed;
- the temporary folder is gone whether the read succeeds or fails;
- the stored source and a fixed note label the findings as planted flaws;
- the endpoint needs a login and stores an ordinary scan.

No test touches the network: the scanners run with recorded registry answers.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import demo as demo_module
from app.demo import (
    DEMO_SOURCE,
    PLANTED_NOTE,
    DemoUnavailable,
    generate_demo_tree,
    is_demo_source,
)
from app.fetch import IntakeError
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from app.scan import run_scanners
from registries_support import RecordingTransport, not_found_route

REPO_DIR = Path(__file__).resolve().parent.parent.parent
MAKE_DEMO = REPO_DIR / "scripts" / "make_demo.py"


def offline_scanners(tree, on_scanner=None):
    """``run_scanners`` with recorded registries, so a test never hits the network."""
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return run_scanners(
        tree,
        npm=NpmRegistry(transport=transport, cache=TimedCache()),
        pypi=PyPiRegistry(transport=transport, cache=TimedCache()),
        osv=OsvClient(transport=transport, cache=TimedCache()),
        on_scanner=on_scanner,
    )


# --- The generator is the only command that runs ---------------------------


def test_only_shipsafe_generator_runs_and_never_through_a_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    real_run = subprocess.run

    def recording_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return real_run(command, **kwargs)

    monkeypatch.setattr(demo_module.subprocess, "run", recording_run)
    tree = generate_demo_tree()

    command = captured["command"]
    assert isinstance(command, list)
    assert command[0] == sys.executable
    assert command[1] == str(MAKE_DEMO)
    # The target is a path ShipSafe chose, never anything a client sent.
    assert command[2].endswith("demo-app")
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    # No shell, a fixed environment, and a timeout.
    assert "shell" not in kwargs or kwargs["shell"] is False
    assert kwargs["timeout"] == demo_module.GENERATOR_TIMEOUT_SECONDS
    assert kwargs["env"] == demo_module.GENERATOR_ENVIRONMENT
    # The generated files were read as data.
    assert {item.path for item in tree.files} >= {"app/config.py", "app/users.py"}


def test_the_demo_tree_is_read_as_data_not_executed(tmp_path: Path) -> None:
    """Nothing in the generated app is run and nothing is installed."""
    tree = generate_demo_tree()

    # The files are present as text, so the scanners can read them.
    paths = {item.path for item in tree.files}
    assert "requirements.txt" in paths
    assert "package.json" in paths
    assert "app/report.py" in paths
    # No install or build output was produced anywhere.
    for item in tree.files:
        assert "node_modules" not in item.path
        assert "__pycache__" not in item.path


# --- The temporary folder never outlives the request ------------------------


def test_the_temporary_folder_is_deleted_after_a_successful_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    monkeypatch.setattr(demo_module.tempfile, "mkdtemp", tracking_mkdtemp)
    generate_demo_tree()

    assert created, "a temporary folder should have been created"
    for path in created:
        assert not Path(path).exists(), f"demo folder left behind: {path}"


def test_the_temporary_folder_is_deleted_when_the_read_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    def explode(*args, **kwargs):
        raise IntakeError("not_found", "That folder does not exist.")

    monkeypatch.setattr(demo_module.tempfile, "mkdtemp", tracking_mkdtemp)
    monkeypatch.setattr(demo_module, "load_from_folder", explode)

    with pytest.raises(DemoUnavailable):
        generate_demo_tree()

    assert created
    for path in created:
        assert not Path(path).exists(), f"demo folder left behind: {path}"


def test_the_temporary_folder_is_deleted_when_the_generator_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    class Failed:
        returncode = 1
        stdout = b""
        stderr = b"something went wrong"

    monkeypatch.setattr(demo_module.tempfile, "mkdtemp", tracking_mkdtemp)
    monkeypatch.setattr(demo_module.subprocess, "run", lambda *a, **k: Failed())

    with pytest.raises(DemoUnavailable) as error:
        generate_demo_tree()

    # The generator's own output never reaches the message.
    assert "something went wrong" not in str(error.value)
    for path in created:
        assert not Path(path).exists()


def test_a_generator_timeout_is_reported_in_shipsafe_words(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="make_demo", timeout=1)

    monkeypatch.setattr(demo_module.subprocess, "run", explode)

    with pytest.raises(DemoUnavailable) as error:
        generate_demo_tree()
    assert str(error.value) == "The demo app could not be generated."


def test_a_missing_generator_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo_module, "MAKE_DEMO_SCRIPT", Path("/nonexistent/make_demo.py"))

    with pytest.raises(DemoUnavailable) as error:
        generate_demo_tree()
    assert str(error.value) == "ShipSafe's demo generator is missing."


# --- The result is labelled as planted --------------------------------------


def test_the_tree_source_and_note_say_the_flaws_are_planted() -> None:
    tree = generate_demo_tree()
    assert tree.source == DEMO_SOURCE
    assert tree.notes[0] == PLANTED_NOTE
    assert is_demo_source(tree.source)
    assert not is_demo_source("zip")
    assert not is_demo_source(None)


def test_a_generated_tree_carries_the_planted_flaws() -> None:
    tree = generate_demo_tree()
    result = offline_scanners(tree)
    rules = {finding.rule for finding in result.findings}
    # The generator plants a shell command and a string-built query, among others.
    assert "python-subprocess-shell-true" in rules
    assert any(finding.scanner.value == "secrets" for finding in result.findings)


# --- The endpoint ----------------------------------------------------------


def test_the_demo_scan_requires_login(client: TestClient) -> None:
    assert client.post("/api/scans/demo").status_code == 401


def test_the_demo_scan_stores_a_report_labelled_as_planted(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import main as main_module

    monkeypatch.setattr(main_module, "run_scanners", offline_scanners)
    response = logged_in.post("/api/scans/demo")

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["source"] == DEMO_SOURCE
    assert body["notes"][0] == PLANTED_NOTE
    assert body["verdict"] == "Do not ship"
    assert body["findings"], "the demo app is expected to have planted findings"

    # The report can be read back, with the same planted labels.
    stored = logged_in.get(f"/api/scans/{body['id']}").json()
    assert stored["source"] == DEMO_SOURCE
    assert PLANTED_NOTE in stored["notes"]


def test_the_demo_scan_never_returns_a_raw_secret(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import main as main_module
    from app.masking import REDACTED

    monkeypatch.setattr(main_module, "run_scanners", offline_scanners)
    response = logged_in.post("/api/scans/demo")
    assert response.status_code == 201

    tree = generate_demo_tree()
    env_text = next(item.text for item in tree.files if item.path == ".env")
    secret = env_text.split("=", 1)[1].strip()
    assert secret
    assert secret not in response.text
    assert REDACTED in response.text


def test_the_demo_scan_refuses_when_the_generator_is_missing(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import main as main_module

    monkeypatch.setattr(main_module, "run_scanners", offline_scanners)
    monkeypatch.setattr(demo_module, "MAKE_DEMO_SCRIPT", Path("/nonexistent/make_demo.py"))

    response = logged_in.post("/api/scans/demo")
    assert response.status_code == 503
    assert response.json()["detail"] == "ShipSafe's demo generator is missing."


def test_a_demo_scan_cannot_be_rescanned(logged_in: TestClient, monkeypatch) -> None:
    from app import main as main_module

    monkeypatch.setattr(main_module, "run_scanners", offline_scanners)
    started = logged_in.post("/api/scans/demo").json()

    response = logged_in.post(f"/api/scans/{started['id']}/rescan")
    assert response.status_code == 409
