"""Tests for the file-kind hint and the per-scanner failure reason.

The hint is only ever shown beside a finding. These tests pin down that it
never hides a finding, never lowers a severity and never changes the verdict.
"""

from __future__ import annotations

import io
import zipfile

from fastapi.testclient import TestClient

from app.paths import classify_path, is_test_or_example


# --- The path hint itself --------------------------------------------------


def test_a_test_file_is_labelled_as_a_test() -> None:
    assert classify_path("packages/shared/src/redaction/masker.test.ts") == "test"
    assert classify_path("apps/server/src/ai/service.test.ts") == "test"
    assert classify_path("apps/server/src/authz.integration.test.ts") == "test"
    assert classify_path("src/db/seed-routes.test.ts") == "test"
    assert classify_path("test_thing.py") == "test"
    assert classify_path("thing_test.go") == "test"
    assert classify_path("conftest.py") == "test"
    assert classify_path("src/__tests__/a.ts") == "test"
    assert classify_path("tests/fixtures/sample.json") == "test"


def test_a_corpus_or_documentation_file_is_labelled_as_an_example() -> None:
    assert classify_path("packages/shared/src/redaction/corpus.ts") == "example"
    assert classify_path("apps/server/src/eval/corpus.ts") == "example"
    assert classify_path("README.md") == "example"
    assert classify_path("SECURITY.md") == "example"
    assert classify_path(".env.example") == "example"
    assert classify_path("docs/guide.md") == "example"
    assert classify_path("examples/demo.ts") == "example"


def test_ordinary_source_is_not_labelled() -> None:
    assert classify_path("apps/server/src/db/migrations.ts") == "source"
    assert classify_path("apps/server/src/app.ts") == "source"
    assert classify_path("apps/web/src/config.ts") == "source"
    assert classify_path("packages/cli/src/index.ts") == "source"
    assert classify_path("packages/shared/src/redaction/detectors.ts") == "source"
    assert classify_path("apps/server/src/eval/harness.ts") == "source"
    assert classify_path("apps/server/src/testing/test-config.ts") == "source"
    assert classify_path("apps/server/package.json") == "source"


def test_an_empty_path_is_source() -> None:
    assert classify_path("") == "source"


def test_a_windows_path_is_read_the_same_way() -> None:
    assert classify_path(r"src\__tests__\a.ts") == "test"


def test_test_wins_over_example() -> None:
    # `fixtures` appears in both lists; a file under a test directory is test
    # data, not an example.
    assert classify_path("tests/fixtures/corpus.ts") == "test"
    assert is_test_or_example("tests/fixtures/corpus.ts")


# --- The hint never changes what is reported -------------------------------


def _zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def test_a_secret_in_a_test_file_is_still_reported_at_full_severity(
    logged_in: TestClient,
) -> None:
    secret = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
    response = logged_in.post(
        "/api/scans",
        files={
            "upload": (
                "demo.zip",
                _zip({"app/config.test.ts": f'const API_KEY = "{secret}";\n'}),
                "application/zip",
            )
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["verdict"] == "Do not ship"
    assert body["counts"]["high"] >= 1
    secret_findings = [
        item for item in body["findings"] if item["scanner"] == "secrets"
    ]
    assert secret_findings
    finding = secret_findings[0]
    assert finding["severity"] == "high"
    assert finding["file_kind"] == "test"
    assert secret not in response.text


def test_a_secret_in_an_example_file_is_still_reported_at_full_severity(
    logged_in: TestClient,
) -> None:
    secret = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
    response = logged_in.post(
        "/api/scans",
        files={
            "upload": (
                "demo.zip",
                _zip({"corpus.ts": f'const API_KEY = "{secret}";\n'}),
                "application/zip",
            )
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["verdict"] == "Do not ship"
    assert body["findings"][0]["file_kind"] == "example"
    assert body["findings"][0]["severity"] == "high"


def test_every_finding_carries_a_file_kind(logged_in: TestClient) -> None:
    secret = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
    response = logged_in.post(
        "/api/scans",
        files={
            "upload": (
                "demo.zip",
                _zip(
                    {
                        "src/app.ts": f'const API_KEY = "{secret}";\n',
                        "src/app.test.ts": f'const OTHER_TOKEN = "{secret}";\n',
                    }
                ),
                "application/zip",
            )
        },
    )
    assert response.status_code == 201, response.text
    kinds = {
        item["file"]: item["file_kind"]
        for item in response.json()["findings"]
        if item["scanner"] == "secrets"
    }
    assert kinds == {"src/app.ts": "source", "src/app.test.ts": "test"}


# --- The incomplete flag and the failure reason ----------------------------


def test_a_complete_scan_is_not_marked_incomplete(logged_in: TestClient) -> None:
    response = logged_in.post(
        "/api/scans",
        files={"upload": ("ok.zip", _zip({"a.py": "x = 1\n"}), "application/zip")},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["incomplete"] is False
    assert body["scanner_failures"] == {}


def test_a_failed_scanner_reports_incomplete_and_a_reason(
    logged_in: TestClient, monkeypatch
) -> None:
    """A registry that cannot be reached marks the scan incomplete with a reason."""
    from app import main as main_module
    from app.registries import RegistryUnavailable
    from app.scan import run_scanners
    from tests.registries_support import RecordingTransport, not_found_route

    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)

    class Unreachable(RecordingTransport):
        def get_json(self, url, headers=None, timeout=8.0):
            raise RegistryUnavailable("the request failed")

    broken = Unreachable(routes)

    def run(tree, on_scanner=None, **kwargs):
        from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache

        return run_scanners(
            tree,
            npm=NpmRegistry(transport=broken, cache=TimedCache()),
            pypi=PyPiRegistry(transport=broken, cache=TimedCache()),
            osv=OsvClient(transport=transport, cache=TimedCache()),
            on_scanner=on_scanner,
        )

    monkeypatch.setattr(main_module, "run_scanners", run)

    response = logged_in.post(
        "/api/scans",
        files={
            "upload": (
                "app.zip",
                _zip({"package.json": '{"dependencies": {"react": "18.2.0"}}'}),
                "application/zip",
            )
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["incomplete"] is True
    assert body["scanner_states"]["packages"] == "failed"
    reason = body["scanner_failures"]["packages"]
    assert "registry could not be reached" in reason
    # The reason is ShipSafe's own words, never anything from the project.
    assert "react" not in reason


def test_a_dependency_manifest_is_not_labelled_as_example_data() -> None:
    """A requirements file is read for real packages, so it is source."""
    assert classify_path("requirements.txt") == "source"
    assert classify_path("requirements-dev.txt") == "source"
    assert classify_path("requirements/base.txt") == "source"
    assert classify_path("constraints.txt") == "source"
    # Prose is still example data.
    assert classify_path("notes.txt") == "example"
