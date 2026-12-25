"""Endpoint tests for the Gemini provider: the notice, the gate, and no key.

What these establish:

- the free-tier notice is required before anything is sent, and until it is
  acknowledged the reader still gets ShipSafe's own text;
- the notice says that Google may use and review submitted content, and that
  private or customer code must not be sent;
- a scan works with no key at all;
- the key never appears in any response.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.ai import SOURCE_AI, SOURCE_BUILTIN
from app.consent import NOTICE
from app.gemini import FUNCTION_NAME, RATE_LIMIT_MESSAGE, GeminiModel
from app.config import GeminiSettings
from conftest import TEST_PASSWORD

GEMINI_KEY = "AIza" + "T" * 35
MODEL = "gemini-3.5-flash-lite"
RISKY = 'def export(filename):\n    return subprocess.check_output("tar " + filename, shell=True)\n'


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class FakeCall:
    def __init__(self, name: str, args: Any) -> None:
        self.name = name
        self.args = args


class FakeResponse:
    def __init__(self, fields: dict[str, Any]) -> None:
        self.function_calls = [FakeCall(FUNCTION_NAME, fields)]


class FakeModels:
    def __init__(self, response: Any = None, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
        self.calls.append({"model": model, "contents": contents})
        if self.error is not None:
            raise self.error
        return self.response


class FakeClient:
    def __init__(self, models: FakeModels) -> None:
        self.models = models


def usable_model() -> tuple[GeminiModel, FakeModels]:
    models = FakeModels(
        FakeResponse(
            {
                "title": "A command is run through a shell",
                "why": "A value from outside can start another command.",
                "fix": "Pass the command as a list and leave shell off.",
            }
        )
    )
    settings = GeminiSettings(api_key=GEMINI_KEY, model=MODEL)
    return GeminiModel(settings, FakeClient(models)), models


def logged_in(client_factory, monkeypatch: pytest.MonkeyPatch, **env: str) -> TestClient:
    monkeypatch.setenv("GEMINI_API_KEY", GEMINI_KEY)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    client = client_factory()
    assert client.post("/api/login", json={"password": TEST_PASSWORD}).status_code == 200
    return client


def scan(client: TestClient) -> dict[str, Any]:
    response = client.post(
        "/api/scans", files={"upload": ("demo.zip", zip_bytes({"app/report.py": RISKY}), "application/zip")}
    )
    assert response.status_code == 201, response.text
    return response.json()


def finding_id(report: dict[str, Any]) -> str:
    return str(report["findings"][0]["id"])


def risky_finding_id(report: dict[str, Any]) -> str:
    """The risky-code finding, which is the one that would use a model."""
    for item in report["findings"]:
        if item["scanner"] == "risky_code":
            return str(item["id"])
    raise AssertionError("no risky-code finding in the report")


# --- The notice -------------------------------------------------------------


def test_the_notice_says_google_may_use_and_review_content() -> None:
    lowered = NOTICE.lower()
    assert "free tier" in lowered
    assert "google may use" in lowered
    assert "review" in lowered
    assert "private or customer code" in lowered


def test_languages_reports_gemini_and_asks_for_the_notice(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    body = client.get("/api/languages").json()

    assert body["ai_configured"] is True
    assert body["provider"] == "gemini"
    assert body["model"] == MODEL
    assert body["notice_required"] is True
    assert body["notice"] == NOTICE
    assert GEMINI_KEY not in json.dumps(body)


def test_nothing_is_sent_to_gemini_before_the_notice_is_acknowledged(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    model, models = usable_model()
    client.app.state.gemini_model = model

    report = scan(client)
    body = client.post(f"/api/findings/{finding_id(report)}/explain", json={"language": "en"}).json()

    assert models.calls == []
    assert body["source"] == SOURCE_BUILTIN
    assert body["notice"] == NOTICE


def test_after_the_notice_gemini_is_used(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    model, models = usable_model()
    client.app.state.gemini_model = model

    report = scan(client)
    assert client.post("/api/ai/notice/acknowledge").status_code == 200
    body = client.post(f"/api/findings/{finding_id(report)}/explain", json={"language": "en"}).json()

    assert len(models.calls) == 1
    assert models.calls[0]["model"] == MODEL
    assert body["source"] == SOURCE_AI
    assert body["notice"] == ""
    assert client.get("/api/languages").json()["notice_required"] is False


def test_the_explanation_never_changes_the_scan(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    model, _ = usable_model()
    client.app.state.gemini_model = model

    report = scan(client)
    before = client.get(f"/api/scans/{report['id']}").json()
    client.post("/api/ai/notice/acknowledge")
    client.post(f"/api/findings/{finding_id(report)}/explain", json={"language": "en"})
    after = client.get(f"/api/scans/{report['id']}").json()

    assert after["verdict"] == before["verdict"]
    assert after["findings"] == before["findings"]


def test_a_rate_limit_is_reported_in_plain_words(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from google.genai import errors

    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    models = FakeModels(error=errors.ClientError(429, {"error": {"message": "quota"}}))
    client.app.state.gemini_model = GeminiModel(
        GeminiSettings(api_key=GEMINI_KEY, model=MODEL), FakeClient(models)
    )

    report = scan(client)
    client.post("/api/ai/notice/acknowledge")
    body = client.post(f"/api/findings/{finding_id(report)}/explain", json={"language": "en"}).json()

    assert body["source"] == SOURCE_BUILTIN
    assert body["notice"] == RATE_LIMIT_MESSAGE
    assert GEMINI_KEY not in json.dumps(body)


def test_generate_fix_sends_nothing_before_the_notice(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = logged_in(client_factory, monkeypatch, GEMINI_MODEL=MODEL)
    model, models = usable_model()
    client.app.state.gemini_model = model

    report = scan(client)
    response = client.post(f"/api/findings/{risky_finding_id(report)}/fix")

    assert response.status_code == 409
    assert response.json()["detail"] == NOTICE
    assert models.calls == []


def test_the_notice_endpoints_need_a_session(client: TestClient) -> None:
    assert client.post("/api/ai/notice/acknowledge").status_code == 401


# --- No key at all ----------------------------------------------------------


def test_a_scan_and_its_explanation_work_with_no_key(logged_in: TestClient) -> None:
    report = scan(logged_in)
    assert report["verdict"] == "Do not ship"

    body = logged_in.post(
        f"/api/findings/{finding_id(report)}/explain", json={"language": "en"}
    ).json()
    assert body["source"] == SOURCE_BUILTIN
    assert body["notice"] == ""

    languages = logged_in.get("/api/languages").json()
    assert languages["ai_configured"] is False
    assert languages["provider"] == ""
    assert languages["model"] == ""
    assert languages["notice_required"] is False


def test_a_scan_with_no_key_never_loads_the_sdk(client_factory) -> None:
    """Scanning must not depend on the optional SDK being installed.

    Run in a separate process with every ``google`` import refused, so the
    answer cannot come from a copy of the SDK another test already imported.
    """
    import subprocess
    import sys
    from pathlib import Path

    script = """
import builtins, io, sys, zipfile
real_import = builtins.__import__
def blocked(name, *args, **kwargs):
    if name == "google" or name.startswith("google."):
        raise ImportError("google-genai is not installed")
    return real_import(name, *args, **kwargs)
builtins.__import__ = blocked
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from app.main import create_app

client = TestClient(create_app())
assert client.post("/api/login", json={"password": "trial"}).status_code == 200
buffer = io.BytesIO()
with zipfile.ZipFile(buffer, "w") as archive:
    archive.writestr("app/report.py", %r)
response = client.post(
    "/api/scans", files={"upload": ("demo.zip", buffer.getvalue(), "application/zip")}
)
report = response.json()
finding = [f for f in report["findings"] if f["scanner"] == "risky_code"][0]
explanation = client.post(
    f"/api/findings/{finding['id']}/explain", json={"language": "en"}
).json()
languages = client.get("/api/languages").json()
print(report["verdict"], explanation["source"], repr(explanation["notice"]), languages["ai_configured"])
""" % (RISKY,)

    database = Path("/tmp") / "shipsafe-no-sdk.db"
    database.unlink(missing_ok=True)
    environment = {
        "PATH": "/usr/bin:/bin",
        "APP_PASSWORD": "trial",
        "SHIPSAFE_DB": str(database),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
    }
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=environment,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "Do not ship builtin '' False"
