"""Tests for the scan API: authentication, refused input and stored results."""

from __future__ import annotations

import io
import os
import sqlite3
import stat
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import MAX_UPLOAD_BYTES, TEST_DB_ENV_NAME
from app.masking import REDACTED
from key_material import generated_key

FAKE_PASSWORD = "pw-" + "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def zip_bytes(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def upload(client: TestClient, data: bytes, name: str = "demo.zip"):
    return client.post("/api/scans", files={"upload": (name, data, "application/zip")})


# --- Authentication --------------------------------------------------------


def test_scan_requires_login(client: TestClient) -> None:
    response = upload(client, zip_bytes({"app.py": "ok = 1\n"}))
    assert response.status_code == 401


def test_scan_by_url_requires_login(client: TestClient) -> None:
    response = client.post("/api/scans", params={"url": "https://github.com/owner/repo"})
    assert response.status_code == 401


def test_scan_get_requires_login(client: TestClient) -> None:
    assert client.get("/api/scans/does-not-exist").status_code == 401


def test_history_requires_login(client: TestClient) -> None:
    assert client.get("/api/history").status_code == 401


# --- Refused input ---------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "https://gitlab.com/owner/repo",
        "https://github.com/owner",
        "https://github.com/../etc",
        "file:///etc/passwd",
        "git@github.com:owner/repo.git",
        "https://github.com.evil.test/owner/repo",
    ],
)
def test_non_github_url_is_refused(logged_in: TestClient, url: str) -> None:
    response = logged_in.post("/api/scans", params={"url": url})
    assert response.status_code == 400
    assert "github.com" in response.json()["detail"] or "repository" in response.json()["detail"]


def test_missing_url_and_upload_is_refused(logged_in: TestClient) -> None:
    response = logged_in.post("/api/scans")
    assert response.status_code == 400
    assert "GitHub URL" in response.json()["detail"]


def test_non_zip_upload_is_refused(logged_in: TestClient) -> None:
    response = upload(logged_in, b"this is not a zip file")
    assert response.status_code == 400
    assert response.json()["reason"] == "not_a_zip"


def test_oversized_upload_is_refused(logged_in: TestClient) -> None:
    response = upload(logged_in, b"PK\x03\x04" + b"0" * (MAX_UPLOAD_BYTES + 1))
    assert response.status_code == 413
    assert "larger than the limit" in response.json()["detail"]


def test_zip_with_path_traversal_is_skipped_not_stored(logged_in: TestClient) -> None:
    data = zip_bytes({"../evil.py": "EVIL = 1\n", "app.py": "ok = 1\n"})
    response = upload(logged_in, data)
    assert response.status_code == 201, response.text
    body = response.json()
    stored_files = {item["file"] for item in body["findings"]}
    assert "evil.py" not in stored_files
    assert not any("evil" in path for path in stored_files)
    assert body["skipped_files"] == 1


def test_zip_with_symlink_is_skipped(logged_in: TestClient) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link.py")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")
        archive.writestr("app.py", "ok = 1\n")
    response = upload(logged_in, buffer.getvalue())
    assert response.status_code == 201, response.text
    assert response.json()["skipped_files"] == 1


def test_uploaded_code_is_not_kept_on_disk(logged_in: TestClient, tmp_path: Path) -> None:
    before = set(tmp_path.iterdir())
    response = upload(logged_in, zip_bytes({"app.py": f'PASSWORD = "{FAKE_PASSWORD}"\n'}))
    assert response.status_code == 201
    # Only the test database may be created; no extracted source files.
    after = {item for item in tmp_path.iterdir()}
    new_items = after - before
    assert all(item.name.endswith(".db") or item.name.startswith("test") for item in new_items)
    for item in tmp_path.rglob("*"):
        if item.is_file() and not item.name.endswith((".db", ".db-wal", ".db-shm")):
            pytest.fail(f"unexpected file left behind: {item}")


# --- Results ---------------------------------------------------------------


def test_scan_with_a_secret_is_do_not_ship(logged_in: TestClient) -> None:
    data = zip_bytes(
        {
            "app/config.py": f'DB_PASSWORD = "{FAKE_PASSWORD}"\n',
            "app/main.py": "print('hello')\n",
        }
    )
    response = upload(logged_in, data)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["verdict"] == "Do not ship"
    assert body["status"] == "complete"
    assert body["counts"]["high"] >= 1
    assert body["findings"][0]["scanner"] == "secrets"
    assert body["findings"][0]["file"] == "app/config.py"
    assert body["findings"][0]["line"] == 1
    assert REDACTED in body["findings"][0]["masked_snippet"]
    assert FAKE_PASSWORD not in response.text


def test_upload_of_clean_code_reports_no_known_issues(logged_in: TestClient) -> None:
    response = upload(logged_in, zip_bytes({"app.py": "print('hello')\n"}))
    assert response.status_code == 201, response.text
    body = response.json()
    # Every scanner now runs, so a clean file gets the "nothing found" verdict.
    # The wording never says the code is safe or secure.
    assert body["verdict"] == "No known issues found"
    assert body["verdict"] not in {"safe", "secure"}
    assert body["scanner_states"]["secrets"] == "ok"
    assert body["scanner_states"]["packages"] == "ok"
    assert body["scanner_states"]["vulnerabilities"] == "ok"
    assert body["scanner_states"]["risky_code"] == "ok"
    assert body["findings"] == []


def test_risky_code_finding_reaches_the_api(logged_in: TestClient) -> None:
    response = upload(
        logged_in,
        zip_bytes(
            {
                "app/report.py": (
                    "import subprocess\n"
                    "\n"
                    "\n"
                    "def export(filename):\n"
                    '    return subprocess.check_output("tar " + filename, shell=True)\n'
                )
            }
        ),
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["verdict"] == "Do not ship"
    risky = [item for item in body["findings"] if item["scanner"] == "risky_code"]
    assert len(risky) == 1
    assert risky[0]["rule"] == "python-subprocess-shell-true"
    assert risky[0]["severity"] == "high"
    assert risky[0]["file"] == "app/report.py"
    assert risky[0]["line"] == 5
    assert body["scanner_states"]["risky_code"] == "ok"


def test_missing_semgrep_makes_the_scan_incomplete(
    logged_in: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("SEMGREP_BIN", "/nonexistent/semgrep")
    response = upload(logged_in, zip_bytes({"app.py": "import os\nos.system('ls')\n"}))
    assert response.status_code == 201, response.text
    body = response.json()
    # The risky-code scanner could not run, so nothing may read as clean.
    assert body["verdict"] == "Scan incomplete"
    assert body["scanner_states"]["risky_code"] == "failed"
    assert any("risky-code scanner could not run" in note for note in body["notes"])
    assert not [item for item in body["findings"] if item["scanner"] == "risky_code"]


def test_findings_are_worst_first(logged_in: TestClient) -> None:
    data = zip_bytes(
        {
            "id_rsa": generated_key(),
            "app.py": f'PASSWORD = "{FAKE_PASSWORD}"\n',
        }
    )
    body = upload(logged_in, data).json()
    severities = [item["severity"] for item in body["findings"]]
    assert severities[0] == "critical"
    assert severities == sorted(severities, key=lambda s: ["critical", "high", "medium", "low"].index(s))


def test_scan_can_be_fetched_by_id(logged_in: TestClient) -> None:
    created = upload(logged_in, zip_bytes({"app.py": f'KEY = "{FAKE_AWS_KEY}"\n'})).json()
    fetched = logged_in.get(f"/api/scans/{created['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == created["id"]
    assert fetched.json()["verdict"] == created["verdict"]


def test_unknown_scan_id_is_404(logged_in: TestClient) -> None:
    assert logged_in.get("/api/scans/deadbeef").status_code == 404


def test_history_lists_scans(logged_in: TestClient) -> None:
    upload(logged_in, zip_bytes({"a.py": "ok = 1\n"}))
    upload(logged_in, zip_bytes({"b.py": f'KEY = "{FAKE_AWS_KEY}"\n'}))
    history = logged_in.get("/api/history").json()
    assert len(history["scans"]) == 2
    assert {item["source"] for item in history["scans"]} == {"zip"}
    assert all("finding_count" in item for item in history["scans"])


def test_no_secret_reaches_the_database_file(logged_in: TestClient) -> None:
    upload(logged_in, zip_bytes({"app.py": f'PASSWORD = "{FAKE_PASSWORD}"\n'}))
    database = Path(os.environ[TEST_DB_ENV_NAME])
    assert database.is_file()
    connection = sqlite3.connect(database)
    try:
        dump = "\n".join(connection.iterdump())
    finally:
        connection.close()
    assert FAKE_PASSWORD not in dump
    assert REDACTED in dump


def test_scan_source_is_recorded_without_file_contents(logged_in: TestClient) -> None:
    body = upload(logged_in, zip_bytes({"app.py": "print('hello')\n"})).json()
    assert body["source"] == "zip"
    assert "print" not in body["source"]
