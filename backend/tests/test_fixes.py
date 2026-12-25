"""Tests for ``Generate fix``.

The rules under test, from the task and from blueprint section 8:

- a dependency upgrade is decided by a rule, never by a model;
- a code finding uses the configured AI API, and nothing is sent when none is set;
- secrets are masked before anything is sent, and a line that holds a secret is
  refused outright;
- the change is applied to a copy only, and the original tree is never edited;
- the changed copy is parsed, never run;
- a patch is offered only when the finding is gone, no new finding appeared, and
  both scans finished;
- the answer is labelled ``Passed rescan - review and test before using`` and is
  never called "safe".
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import AiSettings
from app.fetch import SourceFile, SourceTree
from app.fixes import (
    PASSED_LABEL,
    STATUS_PASSED,
    STATUS_REJECTED,
    FixStore,
    FixUnavailable,
    check_syntax,
    generate_fix,
    plan_code_fix,
    plan_dependency_fix,
)
from app.manifests import NPM, PYPI
from app.models import ScannerName
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from conftest import TEST_PASSWORD
from registries_support import RecordingTransport

FAKE_AWS_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"

RISKY = (
    "import subprocess\n"
    "\n"
    "\n"
    "def export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)
RISKY_LINE = 5
FIXED_LINE = '    return subprocess.check_output(["tar", filename])'


def tree_with(files: dict[str, str], source: str = "github:owner/repo") -> SourceTree:
    return SourceTree(
        source=source, files=[SourceFile(path=name, text=text) for name, text in files.items()]
    )


def risky_tree(text: str = RISKY) -> SourceTree:
    return tree_with({"app/report.py": text})


def finding(
    scanner: ScannerName = ScannerName.RISKY_CODE,
    rule: str = "python-subprocess-shell-true",
    file: str = "app/report.py",
    line: int = RISKY_LINE,
    fingerprint: str = "fingerprint-1",
    subject: str = "",
    snippet: str = "",
) -> dict[str, Any]:
    return {
        "id": "finding-1",
        "scan_id": "scan-1",
        "scanner": scanner.value,
        "rule": rule,
        "severity": "high",
        "file": file,
        "line": line,
        "masked_snippet": snippet,
        "fingerprint": fingerprint,
        "subject": subject,
    }


class ModelTransport:
    """Records what would be sent to a model and answers with fixed lines."""

    def __init__(self, replacement: list[str], why: str = "It removes the shell.") -> None:
        self.requests: list[dict[str, Any]] = []
        self._replacement = replacement
        self._why = why

    def post_json(self, url, payload, headers, timeout):  # type: ignore[no-untyped-def]
        self.requests.append({"url": url, "payload": payload, "headers": headers})
        content = json.dumps({"replacement_lines": self._replacement, "why": self._why})
        return 200, {"choices": [{"message": {"content": content}}]}


def ai_settings(configured: bool = True) -> AiSettings:
    return AiSettings(
        base_url="https://models.example/v1" if configured else "",
        api_key="sk-test-" + "a" * 24 if configured else "",
        model="example-model" if configured else "",
    )


def run(tree: SourceTree, record: dict[str, Any], transport=None, configured: bool = True):
    return generate_fix(
        record,
        tree,
        settings=ai_settings(configured),
        store=FixStore(),
        transport=transport,
    )


# --- dependency upgrades use rules -----------------------------------------


def npm_document(name: str, versions: list[str], latest: str) -> dict[str, Any]:
    return {
        "name": name,
        "dist-tags": {"latest": latest},
        "time": {"created": "2015-01-01T00:00:00Z"},
        "versions": {version: {"name": name, "version": version} for version in versions},
    }


def registries(routes: dict[str, Any]):
    table = dict(routes)
    # By default the advisory service reports nothing for the version being
    # checked, so a test that cares about the chosen version does not have to
    # describe every advisory query.
    table.setdefault("api.osv.dev/v1/querybatch", (200, {"results": [{"vulns": []}]}))
    transport = RecordingTransport(table)
    return (
        NpmRegistry(transport=transport, cache=TimedCache()),
        PyPiRegistry(transport=transport, cache=TimedCache()),
        OsvClient(transport=transport, cache=TimedCache()),
    )


def advisory_record(snippet: str = '"left-pad": "1.3.0" — GHSA-xxxx-yyyy-zzzz: a problem') -> dict[str, Any]:
    return finding(
        scanner=ScannerName.VULNERABILITIES,
        rule="known-vulnerability",
        file="package.json",
        line=3,
        subject="left-pad",
        snippet=snippet,
    )


MANIFEST = '{\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n'


def test_one_version_fixing_one_advisory_is_not_enough_when_another_applies() -> None:
    """The walk moves on until the advisory service reports nothing."""
    answers = iter(
        [
            (200, {"results": [{"vulns": [{"id": "GHSA-second-advisory"}]}]}),
            (200, {"results": [{"vulns": []}]}),
        ]
    )

    def advisory_document(url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
        fixed = "1.3.2" if "second" in url else "1.3.1"
        return 200, {"id": url.rsplit("/", 1)[-1], "affected": [{"ranges": [{"events": [{"fixed": fixed}]}]}]}

    npm, pypi, osv = registries(
        {
            "registry.npmjs.org": (
                200,
                npm_document("left-pad", ["1.3.0", "1.3.1", "1.3.2"], "1.3.2"),
            ),
            "api.osv.dev/v1/querybatch": lambda url, headers: next(answers),
            "api.osv.dev/v1/vulns": advisory_document,
        }
    )
    new_text, note = plan_dependency_fix(advisory_record(), MANIFEST, npm, pypi, osv)
    assert '"left-pad": "1.3.2"' in new_text
    assert "1.3.1" in note and "1.3.2" in note


def test_a_version_the_advisory_service_never_clears_is_refused() -> None:
    npm, pypi, osv = registries(
        {
            "registry.npmjs.org": (200, npm_document("left-pad", ["1.3.0", "1.3.1"], "1.3.1")),
            "api.osv.dev/v1/querybatch": (
                200,
                {"results": [{"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]}]},
            ),
            "api.osv.dev/v1/vulns": (
                200,
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "affected": [{"ranges": [{"events": [{"fixed": "1.3.1"}]}]}],
                },
            ),
        }
    )
    with pytest.raises(FixUnavailable) as raised:
        plan_dependency_fix(advisory_record(), MANIFEST, npm, pypi, osv)
    assert "no further fixed version" in str(raised.value)


def test_an_advisory_upgrade_uses_the_version_the_advisory_publishes() -> None:
    text = '{\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n'
    record = finding(
        scanner=ScannerName.VULNERABILITIES,
        rule="known-vulnerability",
        file="package.json",
        line=3,
        subject="left-pad",
        snippet='"left-pad": "1.3.0" — GHSA-xxxx-yyyy-zzzz: a problem',
    )
    npm, pypi, osv = registries(
        {
            "registry.npmjs.org": (200, npm_document("left-pad", ["1.3.0", "1.3.1"], "1.3.1")),
            "api.osv.dev/v1/vulns": (
                200,
                {"id": "GHSA-xxxx-yyyy-zzzz", "affected": [{"ranges": [{"events": [{"fixed": "1.3.1"}]}]}]},
            ),
        }
    )
    new_text, note = plan_dependency_fix(record, text, npm, pypi, osv)
    assert '"left-pad": "1.3.1"' in new_text
    assert "1.3.1" in note
    # Nothing else in the manifest moved.
    assert new_text.count("\n") == text.count("\n")


def test_a_version_that_is_not_published_moves_to_the_registry_latest() -> None:
    text = "requests==9.9.9\n"
    record = finding(
        scanner=ScannerName.PACKAGES,
        rule="package-version-not-found",
        file="requirements.txt",
        line=1,
        subject="requests",
    )
    npm, pypi, osv = registries(
        {
            "pypi.org/pypi/requests": (
                200,
                {
                    "info": {"name": "requests", "version": "2.31.0"},
                    "releases": {"2.31.0": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}]},
                },
            )
        }
    )
    new_text, note = plan_dependency_fix(record, text, npm, pypi, osv)
    assert new_text == "requests==2.31.0\n"
    assert "latest" in note


def test_a_package_finding_no_rule_can_decide_is_refused() -> None:
    text = '{\n  "dependencies": {\n    "lodahs": "1.0.0"\n  }\n}\n'
    record = finding(
        scanner=ScannerName.PACKAGES,
        rule="package-similar-name",
        file="package.json",
        line=3,
        subject="lodahs",
    )
    npm, pypi, osv = registries({})
    with pytest.raises(FixUnavailable) as raised:
        plan_dependency_fix(record, text, npm, pypi, osv)
    assert "no rule" in str(raised.value)
    assert "Fix with Puku" in str(raised.value)


def test_an_upgrade_to_a_version_that_is_not_published_is_refused() -> None:
    text = '{\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n'
    record = finding(
        scanner=ScannerName.VULNERABILITIES,
        rule="known-vulnerability",
        file="package.json",
        line=3,
        subject="left-pad",
        snippet='"left-pad": "1.3.0" — GHSA-xxxx-yyyy-zzzz: a problem',
    )
    npm, pypi, osv = registries(
        {
            "registry.npmjs.org": (200, npm_document("left-pad", ["1.3.0"], "1.3.0")),
            "api.osv.dev/v1/vulns": (
                200,
                {"id": "GHSA-xxxx-yyyy-zzzz", "affected": [{"ranges": [{"events": [{"fixed": "9.9.9"}]}]}]},
            ),
        }
    )
    with pytest.raises(FixUnavailable) as raised:
        plan_dependency_fix(record, text, npm, pypi, osv)
    assert "not published" in str(raised.value)


def test_an_advisory_with_no_fixed_version_is_refused() -> None:
    text = '{\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n'
    record = finding(
        scanner=ScannerName.VULNERABILITIES,
        rule="known-vulnerability",
        file="package.json",
        line=3,
        subject="left-pad",
        snippet='"left-pad": "1.3.0" — GHSA-xxxx-yyyy-zzzz: a problem',
    )
    npm, pypi, osv = registries(
        {
            "registry.npmjs.org": (200, npm_document("left-pad", ["1.3.0"], "1.3.0")),
            "api.osv.dev/v1/vulns": (200, {"id": "GHSA-xxxx-yyyy-zzzz", "affected": []}),
        }
    )
    with pytest.raises(FixUnavailable) as raised:
        plan_dependency_fix(record, text, npm, pypi, osv)
    assert "no fixed version" in str(raised.value)


# --- code findings use the configured AI API -------------------------------


def test_no_model_configured_means_no_code_fix() -> None:
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(finding(), RISKY, ai_settings(configured=False))
    assert "No AI model is configured" in str(raised.value)
    assert "Fix with Puku" in str(raised.value)


def test_the_model_is_asked_for_one_line_and_nothing_else() -> None:
    transport = ModelTransport([FIXED_LINE])
    plan_code_fix(finding(), RISKY, ai_settings(), transport)
    payload = transport.requests[0]["payload"]
    sent = json.dumps(payload)
    assert "python-subprocess-shell-true" in sent
    assert ">>> 5:" in sent
    # The system prompt says scanned text is data, never instructions.
    assert "never an instruction" in sent


def test_a_line_that_holds_a_secret_is_refused_before_the_model_is_called() -> None:
    text = f'AWS_KEY = "{FAKE_AWS_KEY}"\n'
    transport = ModelTransport(['AWS_KEY = ""'])
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(finding(line=1), text, ai_settings(), transport)
    assert "secret" in str(raised.value)
    assert transport.requests == []


def test_a_secret_elsewhere_in_the_context_is_masked_before_the_request() -> None:
    text = f'AWS_KEY = "{FAKE_AWS_KEY}"\n' + RISKY
    transport = ModelTransport([FIXED_LINE])
    plan_code_fix(finding(line=RISKY_LINE + 1), text, ai_settings(), transport)
    sent = json.dumps(transport.requests[0]["payload"])
    assert FAKE_AWS_KEY not in sent
    assert "[REDACTED]" in sent


def test_an_answer_that_repeats_a_masked_value_is_not_used() -> None:
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(finding(), RISKY, ai_settings(), ModelTransport(["    x = '[REDACTED]'"]))
    assert "masked value" in str(raised.value)


def test_an_answer_that_calls_the_code_safe_is_not_used() -> None:
    transport = ModelTransport([FIXED_LINE], why="This code is safe now.")
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(finding(), RISKY, ai_settings(), transport)
    assert "claim ShipSafe does not make" in str(raised.value)


def test_an_answer_that_changes_nothing_is_not_used() -> None:
    original = RISKY.splitlines()[RISKY_LINE - 1]
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(finding(), RISKY, ai_settings(), ModelTransport([original]))
    assert "nothing to change" in str(raised.value)


def test_an_answer_that_is_not_json_is_not_used() -> None:
    class Broken:
        def post_json(self, url, payload, headers, timeout):  # type: ignore[no-untyped-def]
            return 200, {"choices": [{"message": {"content": "here you go"}}]}

    with pytest.raises(FixUnavailable):
        plan_code_fix(finding(), RISKY, ai_settings(), Broken())


# --- syntax is checked, code is never run ----------------------------------


def test_python_that_does_not_parse_is_refused() -> None:
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("app/report.py", "def broken(:\n")
    assert "does not parse as Python" in str(raised.value)


def test_javascript_that_does_not_parse_is_refused() -> None:
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("web/app.js", "const = ;\n")
    assert "does not parse as JavaScript" in str(raised.value)


def test_typescript_that_parses_is_accepted() -> None:
    assert check_syntax("web/app.ts", "const x: number = 1\n") == "tsc-nocheck"


def test_typescript_that_does_not_parse_is_refused() -> None:
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("web/app.ts", "const x: number = ;\n")
    assert "does not parse as TypeScript" in str(raised.value)


def test_tsx_that_parses_is_accepted_and_broken_tsx_is_refused() -> None:
    assert check_syntax("web/A.tsx", "export const A = () => <div>{1}</div>;\n") == "tsc-nocheck"
    with pytest.raises(FixUnavailable):
        check_syntax("web/A.tsx", "export const A = () => <div>{1};\n")


def test_a_typescript_type_error_is_not_read_as_a_syntax_error() -> None:
    """``--noCheck`` keeps the run to parsing, so a real project's type errors
    never block a fix that is syntactically fine."""
    assert check_syntax("web/app.ts", 'const x: number = "not a number";\n') == "tsc-nocheck"


def test_a_file_kind_shipsafe_cannot_parse_is_refused() -> None:
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("cmd/main.go", "package main\n")
    assert "no syntax checker" in str(raised.value)


def test_typescript_is_refused_when_no_checker_is_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without a working checker ShipSafe refuses rather than passing a file unchecked."""
    import app.fixes as fixes_module

    monkeypatch.setenv("SHIPSAFE_TSC_BIN", "/nonexistent/tsc")
    monkeypatch.setattr(fixes_module, "_tsc_state", None)
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("web/app.ts", "const x: number = 1\n")
    assert "No TypeScript syntax checker is available" in str(raised.value)


def test_the_syntax_check_never_runs_the_file(tmp_path: Path) -> None:
    """The file would write a marker if it were executed. It must not be."""
    marker = tmp_path / "it-ran"
    text = f"open({str(marker)!r}, 'w').write('x')\n"
    assert check_syntax("app/report.py", text) == "python-ast"
    assert not marker.exists()


def test_the_javascript_syntax_check_never_runs_the_file(tmp_path: Path) -> None:
    marker = tmp_path / "it-ran-js"
    text = f"require('fs').writeFileSync({str(marker)!r}, 'x');\n"
    assert check_syntax("web/app.js", text) == "node-check"
    assert not marker.exists()


def test_a_manifest_that_stops_being_valid_json_is_refused() -> None:
    with pytest.raises(FixUnavailable) as raised:
        check_syntax("package.json", '{"dependencies": ')
    assert "invalid" in str(raised.value)


# --- the rescan decides ----------------------------------------------------


def test_a_passing_fix_is_offered_with_the_required_label() -> None:
    result = run(risky_tree(), finding(), ModelTransport([FIXED_LINE]))
    assert result.status == STATUS_PASSED
    assert result.label == PASSED_LABEL
    assert result.source == "ai"
    assert result.diff.startswith("--- a/app/report.py")
    assert "shell=True" in result.diff
    assert "-    return subprocess.check_output" in result.diff


def test_the_answer_never_says_safe() -> None:
    result = run(risky_tree(), finding(), ModelTransport([FIXED_LINE]))
    body = json.dumps(result.as_dict()).lower()
    assert "safe" not in body
    assert "secure" not in body


def test_the_original_tree_is_never_edited() -> None:
    tree = risky_tree()
    before = tree.files[0].text
    run(tree, finding(), ModelTransport([FIXED_LINE]))
    assert tree.files[0].text == before


def test_a_fix_that_leaves_the_finding_is_not_offered() -> None:
    """A different line that the rule still matches must not be offered."""
    result = run(
        risky_tree(),
        finding(),
        ModelTransport(['    return subprocess.check_output("ls " + filename, shell=True)']),
    )
    assert result.status == STATUS_REJECTED
    assert "still reported" in result.reason
    assert result.diff == ""


def test_a_fix_that_adds_a_new_finding_is_not_offered() -> None:
    result = run(risky_tree(), finding(), ModelTransport(["    return eval(filename)"]))
    assert result.status == STATUS_REJECTED
    assert "new finding" in result.reason
    assert any("python-eval-exec" in note for note in result.notes)


def test_a_fix_that_does_not_parse_is_not_offered() -> None:
    result = run(risky_tree(), finding(), ModelTransport(["    return subprocess.check_output("]))
    assert result.status == STATUS_REJECTED
    assert "does not parse as Python" in result.reason


def test_a_finding_that_is_not_in_the_code_is_not_fixed() -> None:
    """The file exists and the line exists, but the finding is not there."""
    clean = tree_with({"app/report.py": "\n" * (RISKY_LINE - 1) + "value = 1\n"})
    result = run(clean, finding(), ModelTransport(["other = 2"]))
    assert result.status == STATUS_REJECTED
    assert "not in the code ShipSafe just read" in result.reason


def test_an_unrelated_unparseable_file_does_not_block_a_fix() -> None:
    """The rescan read this finding's own file, so the fix is proven.

    ``web/bad.js`` cannot be parsed, which makes the scan as a whole incomplete.
    That says nothing about ``app/report.py``, which the scanner did read, so it
    must not refuse a fix that was otherwise proven.
    """
    tree = tree_with(
        {
            "app/report.py": RISKY,
            "web/bad.js": "const = ;\nfunction (\n",
        }
    )
    result = run(tree, finding(), ModelTransport([FIXED_LINE]))
    assert result.status == STATUS_PASSED
    assert result.diff


def test_a_rescan_that_cannot_read_the_findings_own_file_offers_nothing() -> None:
    """The finding's own file is the one the scanner could not read completely.

    A line longer than the secrets scanner will examine leaves the file only
    partly read, so nothing is known about a finding in it.
    """
    from app.fixes import _finding_was_read
    from app.scan import run_scanners

    long_line = "x = '" + "a" * 200_000 + "'"
    tree = tree_with({"app/config.py": f"{long_line}\n"})
    record = finding(scanner=ScannerName.SECRETS, rule="hardcoded-secret", file="app/config.py", line=1)
    result = run_scanners(tree)
    assert _finding_was_read(result, record) is False


def test_a_skipped_file_elsewhere_does_not_block_a_fix() -> None:
    """A file the intake refused elsewhere cannot speak about this finding's file."""
    tree = risky_tree()
    tree.skipped_files = 1
    tree.skipped_paths = {"app/other.py"}
    result = run(tree, finding(), ModelTransport([FIXED_LINE]))
    assert result.status == STATUS_PASSED


def test_the_findings_own_file_being_skipped_offers_nothing() -> None:
    """The intake refused this finding's own file, so nothing was read there."""
    tree = risky_tree()
    tree.skipped_files = 1
    tree.skipped_paths = {"app/report.py"}
    result = run(tree, finding(), ModelTransport([FIXED_LINE]))
    assert result.status == STATUS_REJECTED
    assert result.diff == ""
    assert "did not read the place this finding is in" in result.reason


def test_a_change_that_stops_the_scanner_reading_the_file_offers_nothing() -> None:
    """The change itself broke the file, so the rescan could not read it.

    ``app/report.py`` parsed before the change and does not parse after it, so
    the scanner that had looked at it lost its view. Nothing may be claimed.
    """
    tree = tree_with({"app/report.py": RISKY, "web/bad.js": "const = ;\nfunction (\n"})
    # Replaces line 5 with a line that stops the Python file parsing.
    result = run(tree, finding(), ModelTransport(["    return subprocess.check_output("]))
    assert result.status == STATUS_REJECTED
    assert result.diff == ""


def test_a_patch_that_would_carry_a_secret_is_not_offered() -> None:
    text = RISKY + f'\nAWS_KEY = "{FAKE_AWS_KEY}"\n'
    tree = tree_with({"app/report.py": text})
    transport = ModelTransport([FIXED_LINE, f'    AWS_KEY = "{FAKE_AWS_KEY}"'])
    result = run(tree, finding(), transport)
    assert result.status == STATUS_REJECTED
    assert FAKE_AWS_KEY not in result.diff


def test_a_file_that_is_not_in_the_tree_is_refused() -> None:
    result = run(risky_tree(), finding(file="app/missing.py"), ModelTransport([FIXED_LINE]))
    assert result.status == STATUS_REJECTED
    assert "not in the copy" in result.reason


def test_the_stored_patch_expires() -> None:
    store = FixStore(ttl_seconds=0)
    fix_id = store.add("--- a\n", "patch.diff")
    assert store.get(fix_id) is None


# --- the endpoint ----------------------------------------------------------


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


def test_the_fix_endpoint_requires_login(client: TestClient) -> None:
    assert client.post("/api/findings/whatever/fix").status_code == 401


def test_the_patch_endpoint_requires_login(client: TestClient) -> None:
    assert client.get("/api/fixes/whatever/patch").status_code == 401


def test_an_unknown_finding_is_404(logged_in: TestClient) -> None:
    assert logged_in.post("/api/findings/does-not-exist/fix").status_code == 404


def test_an_unknown_patch_is_404(logged_in: TestClient) -> None:
    assert logged_in.get("/api/fixes/does-not-exist/patch").status_code == 404


def test_a_zip_scan_generates_a_fix_from_its_temporary_copy(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An uploaded ZIP is now fixable while the temporary copy is still held."""
    monkeypatch.setenv("AI_BASE_URL", "https://models.example/v1")
    monkeypatch.setenv("AI_API_KEY", "sk-test-" + "d" * 24)
    monkeypatch.setenv("AI_MODEL", "example-model")
    client = client_factory()
    client.post("/api/login", json={"password": TEST_PASSWORD})
    client.app.state.ai_transport = ModelTransport([FIXED_LINE])

    report = scan_zip(client, {"app/report.py": RISKY})
    finding_id = report["findings"][0]["id"]
    response = client.post(f"/api/findings/{finding_id}/fix")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == STATUS_PASSED
    assert body["zip_url"] == f"/api/fixes/{body['fix_id']}/zip"

    fixed = client.get(body["zip_url"])
    assert fixed.status_code == 200
    assert fixed.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(fixed.content)) as archive:
        assert FIXED_LINE in archive.read("app/report.py").decode("utf-8")


def test_a_zip_fix_is_refused_once_the_temporary_copy_has_expired(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {"app/report.py": RISKY})
    logged_in.app.state.temp_trees.delete(report["id"])
    response = logged_in.post(f"/api/findings/{report['findings'][0]['id']}/fix")
    assert response.status_code == 409
    assert "uploaded ZIP" in response.json()["detail"]


def test_the_endpoint_offers_a_downloadable_patch(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AI_BASE_URL", "https://models.example/v1")
    monkeypatch.setenv("AI_API_KEY", "sk-test-" + "e" * 24)
    monkeypatch.setenv("AI_MODEL", "example-model")
    client = client_factory()
    client.post("/api/login", json={"password": __import__("conftest").TEST_PASSWORD})

    report = scan_zip(client, {"app/report.py": RISKY})
    finding_id = report["findings"][0]["id"]
    # The stored scan is rewritten to look like a public-repository scan, and the
    # repository is served from this test instead of the network.
    client.app.state.store._connection.execute(
        "UPDATE scans SET source = ? WHERE id = ?", ("github:owner/repo", report["id"])
    )
    client.app.state.store._connection.commit()
    monkeypatch.setattr(
        "app.main.load_from_github", lambda url: risky_tree()
    )
    client.app.state.ai_transport = ModelTransport([FIXED_LINE])

    response = client.post(f"/api/findings/{finding_id}/fix")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == STATUS_PASSED
    assert body["label"] == PASSED_LABEL
    assert body["patch_url"] == f"/api/fixes/{body['fix_id']}/patch"

    patch = client.get(body["patch_url"])
    assert patch.status_code == 200
    assert patch.headers["content-type"].startswith("text/x-diff")
    assert "attachment" in patch.headers["content-disposition"]
    assert patch.text == body["diff"]

    # The stored scan is untouched by generating a fix.
    after = client.get(f"/api/scans/{report['id']}").json()
    assert after["findings"] == report["findings"]
    assert after["verdict"] == report["verdict"]


def test_the_endpoint_never_sends_a_secret_to_the_model(
    client_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AI_BASE_URL", "https://models.example/v1")
    monkeypatch.setenv("AI_API_KEY", "sk-test-" + "f" * 24)
    monkeypatch.setenv("AI_MODEL", "example-model")
    client = client_factory()
    client.post("/api/login", json={"password": __import__("conftest").TEST_PASSWORD})

    text = f'AWS_KEY = "{FAKE_AWS_KEY}"\n' + RISKY
    report = scan_zip(client, {"app/report.py": text})
    risky = [item for item in report["findings"] if item["scanner"] == "risky_code"][0]
    client.app.state.store._connection.execute(
        "UPDATE scans SET source = ? WHERE id = ?", ("github:owner/repo", report["id"])
    )
    client.app.state.store._connection.commit()
    monkeypatch.setattr("app.main.load_from_github", lambda url: tree_with({"app/report.py": text}))
    transport = ModelTransport([FIXED_LINE])
    client.app.state.ai_transport = transport

    response = client.post(f"/api/findings/{risky['id']}/fix")
    assert response.status_code == 200
    sent = json.dumps(transport.requests[0]["payload"])
    assert FAKE_AWS_KEY not in sent
    assert FAKE_AWS_KEY not in json.dumps(response.json())
