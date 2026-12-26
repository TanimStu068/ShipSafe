"""Tests for downloading the whole scanned project with its proven fixes in it.

What is under test:

- the download is offered while ShipSafe holds its copy of the code, and says
  why when it does not;
- the ZIP holds the scanned code with every fix that passed its own rescan
  applied, and nothing else changed;
- a fix that was refused never reaches the ZIP;
- a GitHub scan can be downloaded after its copy expired, because the
  repository is fetched again;
- nothing is written to disk and the reader's own files are never touched.
"""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from conftest import TEST_PASSWORD

RISKY = (
    "import subprocess\n"
    "\n"
    "\n"
    "def export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)
FIXED_LINE = '    return subprocess.check_output(["tar", filename])'
OTHER = "def add(a, b):\n    return a + b\n"
CALC = "def run(text):\n    return eval(text)\n"
CALC_FIXED_LINE = "    return ast.literal_eval(text)"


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


def archive(data: bytes) -> dict[str, str]:
    with zipfile.ZipFile(io.BytesIO(data)) as zipped:
        return {name: zipped.read(name).decode("utf-8") for name in zipped.namelist()}


def risky_finding(
    report: dict[str, Any], path: str = "app/report.py"
) -> dict[str, Any]:
    return [
        item
        for item in report["findings"]
        if item["scanner"] == "risky_code" and item["file"] == path
    ][0]


def eval_finding(report: dict[str, Any], path: str = "app/calc.py") -> dict[str, Any]:
    return [
        item
        for item in report["findings"]
        if item["file"] == path and "eval" in item["masked_snippet"].lower()
    ][0]


class ScriptedModel:
    """Answers with one proposed edit to one file."""

    def __init__(self, path: str, start: int, replacement: list[str]) -> None:
        self.path = path
        self.start = start
        self.replacement = replacement

    def step(self, *, system: str, user: str, timeout_ms: int) -> dict[str, Any]:
        return {
            "action": "propose_edit",
            "path": self.path,
            "start_line": str(self.start),
            "end_line": str(self.start),
            "replacement_lines": self.replacement,
            "why": "It removes the risky call.",
        }


def agent_client(client_factory, monkeypatch: pytest.MonkeyPatch, model) -> TestClient:
    monkeypatch.setenv("AI_BASE_URL", "https://models.example/v1")
    monkeypatch.setenv("AI_API_KEY", "sk-test-" + "a" * 24)
    monkeypatch.setenv("AI_MODEL", "example-model")
    client = client_factory()
    client.post("/api/login", json={"password": TEST_PASSWORD})
    client.app.state.agent_model = model
    return client


def fix(client: TestClient, finding_id: str) -> dict[str, Any]:
    import time

    started = client.post(f"/api/findings/{finding_id}/agent")
    assert started.status_code == 202, started.text
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        body = client.get(f"/api/agent/{started.json()['job_id']}").json()
        if body["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("the agent job did not finish in time")


# --- the answer about the download ------------------------------------------


def test_the_project_download_requires_login(client: TestClient) -> None:
    assert client.get("/api/scans/whatever/project").status_code == 401
    assert client.get("/api/scans/whatever/project.zip").status_code == 401


def test_an_unknown_scan_has_no_project_download(logged_in: TestClient) -> None:
    assert logged_in.get("/api/scans/does-not-exist/project").status_code == 404
    assert logged_in.get("/api/scans/does-not-exist/project.zip").status_code == 404


def test_a_scan_with_no_fix_yet_offers_the_unchanged_project(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY, "app/main.py": OTHER})

    state = logged_in.get(f"/api/scans/{report['id']}/project").json()

    assert state["available"] is True
    assert state["fixed_files"] == []
    assert state["download_url"] == f"/api/scans/{report['id']}/project.zip"
    assert state["reason"] == ""


def test_a_scan_whose_copy_expired_says_why_and_offers_nothing(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY})
    logged_in.app.state.temp_trees.delete(report["id"])

    state = logged_in.get(f"/api/scans/{report['id']}/project").json()

    assert state["available"] is False
    assert state["download_url"] == ""
    assert "no longer holds a copy" in state["reason"]
    assert logged_in.get(f"/api/scans/{report['id']}/project.zip").status_code == 409


# --- what the ZIP holds -----------------------------------------------------


def test_the_zip_is_the_scanned_code_when_nothing_was_fixed(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY, "app/main.py": OTHER})

    response = logged_in.get(f"/api/scans/{report['id']}/project.zip")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert "attachment" in response.headers["content-disposition"]
    assert archive(response.content) == {"app/report.py": RISKY, "app/main.py": OTHER}


def test_the_zip_holds_the_code_with_a_proven_fix_applied(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": RISKY, "app/main.py": OTHER})
    body = fix(client, risky_finding(report)["id"])
    assert body["result"]["status"] == "passed_rescan"

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["fixed_files"] == ["app/report.py"]

    files = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)
    assert files["app/report.py"].splitlines()[-1] == FIXED_LINE
    # Everything the fix did not touch is exactly as it was scanned.
    assert files["app/main.py"] == OTHER


def test_a_fix_from_generate_fix_is_in_the_zip_too(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The synchronous ``Generate fix`` button records its proven fix as well."""
    import json

    class Transport:
        def post_json(self, url, payload, headers, timeout):  # type: ignore[no-untyped-def]
            content = json.dumps({"replacement_lines": [FIXED_LINE], "why": "No shell."})
            return 200, {"choices": [{"message": {"content": content}}]}

    monkeypatch.setenv("AI_BASE_URL", "https://models.example/v1")
    monkeypatch.setenv("AI_API_KEY", "sk-test-" + "b" * 24)
    monkeypatch.setenv("AI_MODEL", "example-model")
    client = client_factory()
    client.post("/api/login", json={"password": TEST_PASSWORD})
    client.app.state.ai_transport = Transport()

    report = scan_zip(client, {"app/report.py": RISKY})
    response = client.post(f"/api/findings/{risky_finding(report)['id']}/fix")
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "passed_rescan"

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["fixed_files"] == ["app/report.py"]
    files = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)
    assert files["app/report.py"].splitlines()[-1] == FIXED_LINE


def test_the_download_uses_a_safe_attachment_header(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY})

    response = logged_in.get(f"/api/scans/{report['id']}/project.zip")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert response.headers["content-disposition"].startswith("attachment; filename=")
    assert response.headers["x-content-type-options"] == "nosniff"


def test_two_proven_fixes_that_touch_the_same_lines_are_refused(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each patch was proven alone, but together they cannot both apply."""
    from app.fixes import _unified_diff

    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": RISKY})
    fix(client, risky_finding(report)["id"])
    client.app.state.scan_fixes._diffs[report["id"]]["app/report.py"].append(
        _unified_diff("app/report.py", RISKY, RISKY.replace("shell=True", "shell=False"))
    )

    response = client.get(f"/api/scans/{report['id']}/project.zip")

    assert response.status_code == 409
    assert "scan it again" in response.json()["detail"].lower()


def test_a_refused_fix_never_reaches_the_zip(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = agent_client(
        client_factory,
        monkeypatch,
        ScriptedModel("app/report.py", 5, ["    return eval(filename)"]),
    )
    report = scan_zip(client, {"app/report.py": RISKY})
    body = fix(client, risky_finding(report)["id"])
    assert body["result"]["status"] == "rejected"

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["fixed_files"] == []

    files = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)
    assert files["app/report.py"] == RISKY


def test_two_proven_fixes_in_different_files_are_both_in_the_zip(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": RISKY, "app/calc.py": CALC})
    first = fix(client, risky_finding(report)["id"])
    assert first["result"]["status"] == "passed_rescan"
    client.app.state.agent_model = ScriptedModel("app/calc.py", 2, [CALC_FIXED_LINE])
    second = fix(client, eval_finding(report)["id"])
    assert second["result"]["status"] == "passed_rescan"

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["fixed_files"] == ["app/calc.py", "app/report.py"]

    files = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)
    assert files["app/report.py"].splitlines()[-1] == FIXED_LINE
    assert files["app/calc.py"].splitlines()[-1] == CALC_FIXED_LINE


def test_two_proven_fixes_in_one_file_are_both_in_the_zip(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    both = RISKY + "\n\ndef load(name):\n    return eval(name)\n"
    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": both})
    first = fix(client, risky_finding(report)["id"])
    assert first["result"]["status"] == "passed_rescan"
    client.app.state.agent_model = ScriptedModel(
        "app/report.py", 9, ["    return ast.literal_eval(name)"]
    )
    second = fix(client, eval_finding(report, "app/report.py")["id"])
    assert second["result"]["status"] == "passed_rescan"

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["fixed_files"] == ["app/report.py"]

    lines = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)[
        "app/report.py"
    ].splitlines()
    assert lines[4] == FIXED_LINE
    assert lines[8] == "    return ast.literal_eval(name)"


# --- a GitHub scan after its copy expired -----------------------------------


def test_a_github_scan_is_fetched_again_to_build_the_zip(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.fetch import SourceFile, SourceTree

    tree = SourceTree(
        source="github:owner/repo",
        files=[
            SourceFile(path="app/report.py", text=RISKY),
            SourceFile(path="app/main.py", text=OTHER),
        ],
    )
    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": RISKY, "app/main.py": OTHER})
    fix(client, risky_finding(report)["id"])
    client.app.state.store._connection.execute(
        "UPDATE scans SET source = ? WHERE id = ?", ("github:owner/repo", report["id"])
    )
    client.app.state.store._connection.commit()
    client.app.state.temp_trees.delete(report["id"])
    monkeypatch.setattr("app.main.load_from_github", lambda url: tree)

    state = client.get(f"/api/scans/{report['id']}/project").json()
    assert state["available"] is True
    assert state["fixed_files"] == ["app/report.py"]

    files = archive(client.get(f"/api/scans/{report['id']}/project.zip").content)
    assert files["app/report.py"].splitlines()[-1] == FIXED_LINE


def test_a_fix_for_a_file_the_copy_no_longer_holds_is_not_offered(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.fetch import SourceFile, SourceTree

    tree = SourceTree(
        source="github:owner/repo", files=[SourceFile(path="app/main.py", text=OTHER)]
    )
    client = agent_client(
        client_factory, monkeypatch, ScriptedModel("app/report.py", 5, [FIXED_LINE])
    )
    report = scan_zip(client, {"app/report.py": RISKY})
    fix(client, risky_finding(report)["id"])
    client.app.state.store._connection.execute(
        "UPDATE scans SET source = ? WHERE id = ?", ("github:owner/repo", report["id"])
    )
    client.app.state.store._connection.commit()
    client.app.state.temp_trees.delete(report["id"])
    monkeypatch.setattr("app.main.load_from_github", lambda url: tree)

    assert client.get(f"/api/scans/{report['id']}/project.zip").status_code == 409


# --- nothing is left behind -------------------------------------------------


def test_building_the_zip_writes_nothing_to_disk(
    logged_in: TestClient, tmp_path
) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY})
    before = sorted(item.name for item in tmp_path.iterdir())

    logged_in.get(f"/api/scans/{report['id']}/project.zip")

    assert sorted(item.name for item in tmp_path.iterdir()) == before


def test_downloading_never_changes_what_the_scan_stored(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY})
    before = logged_in.get(f"/api/scans/{report['id']}").json()

    logged_in.get(f"/api/scans/{report['id']}/project.zip")

    assert logged_in.get(f"/api/scans/{report['id']}").json() == before
