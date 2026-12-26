"""Tests for the risky-code scanner and for ShipSafe's Semgrep rules.

Two kinds of check live here:

1. The rule files themselves. ``semgrep --test`` is run over
   ``backend/tests/risky_code``, where every rule has a vulnerable and a safe
   example, so a rule that starts matching ordinary code fails the suite.
2. The scanner that runs those rules: it must use ShipSafe's rules only, must
   ignore the target's own configuration, must not report a secret value, and
   must raise rather than look clean when Semgrep cannot finish.

These tests run the real Semgrep binary. A test that needs it is skipped, never
passed, when it is missing.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from app.masking import REDACTED
from app.models import ScannerName, Severity
from app.scanners.risky_code import (
    RULES_DIR,
    RULES_FILES,
    SCANNED_SUFFIXES,
    RiskyCodeUnavailable,
    rules_are_present,
    scan_risky_code,
    semgrep_executable,
)

TESTS_DIR = Path(__file__).resolve().parent
RULE_TARGETS = TESTS_DIR / "risky_code"

# Fake values that are never real credentials.
FAKE_KEY = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
WEAK_KEY = "hunter2hunter2"

needs_semgrep = pytest.mark.skipif(
    semgrep_executable() is None, reason="semgrep is not installed"
)


def _scan(files: list[tuple[str, str]]):
    return scan_risky_code(files)


def _rules(results, rule: str) -> list:
    return [item for item in results if item.rule == rule]


def test_the_rule_files_ship_with_shipsafe() -> None:
    assert rules_are_present()
    for name in RULES_FILES:
        assert (RULES_DIR / name).is_file()


@needs_semgrep
def test_every_rule_passes_its_own_vulnerable_and_safe_examples() -> None:
    """``semgrep --test`` fails when a safe example is flagged or a vulnerable
    example is missed, so a false alarm or a silent gap breaks the suite."""
    executable = semgrep_executable()
    assert executable is not None
    completed = subprocess.run(
        [
            executable,
            "--test",
            "--metrics=off",
            "--disable-version-check",
            "--config",
            str(RULES_DIR),
            str(RULE_TARGETS),
        ],
        capture_output=True,
        timeout=300,
        check=False,
    )
    output = completed.stdout.decode("utf-8", errors="replace")
    assert completed.returncode == 0, output + completed.stderr.decode(
        "utf-8", errors="replace"
    )
    assert "All tests passed" in output


@needs_semgrep
def test_every_rule_has_both_a_vulnerable_and_a_safe_example() -> None:
    """A rule with only vulnerable examples could drift into false alarms."""
    rule_ids: set[str] = set()
    for name in RULES_FILES:
        document = (RULES_DIR / name).read_text()
        rule_ids.update(
            line.split("- id:")[1].strip()
            for line in document.splitlines()
            if line.strip().startswith("- id:")
        )
    assert len(rule_ids) == 15

    annotated_vulnerable: set[str] = set()
    annotated_safe: set[str] = set()
    for target in sorted(RULE_TARGETS.glob("*")):
        for line in target.read_text().splitlines():
            marker = line.strip()
            if marker.startswith("// ruleid:") or marker.startswith("# ruleid:"):
                annotated_vulnerable.add(marker.split(":", 1)[1].strip())
            if marker.startswith("// ok:") or marker.startswith("# ok:"):
                annotated_safe.add(marker.split(":", 1)[1].strip())
    assert annotated_vulnerable == rule_ids
    assert annotated_safe == rule_ids


@needs_semgrep
def test_sql_built_from_a_string_is_reported() -> None:
    outcome = _scan(
        [
            (
                "app/users.py",
                "import sqlite3\n"
                "\n"
                "\n"
                "def find_user(connection, username):\n"
                "    query = \"SELECT id FROM users WHERE name = '\" + username + \"'\"\n"
                "    return connection.execute(query).fetchall()\n",
            )
        ]
    )
    findings = _rules(outcome.findings, "python-sql-string-building")
    assert len(findings) == 1
    assert findings[0].scanner is ScannerName.RISKY_CODE
    assert findings[0].severity is Severity.HIGH
    assert findings[0].file == "app/users.py"
    assert findings[0].line == 6
    assert not outcome.incomplete


@needs_semgrep
def test_a_parameterised_query_is_not_reported() -> None:
    outcome = _scan(
        [
            (
                "app/users.py",
                "def find_user(connection, username):\n"
                "    return connection.execute(\n"
                '        "SELECT id FROM users WHERE name = ?", (username,)\n'
                "    ).fetchall()\n",
            )
        ]
    )
    assert outcome.findings == []
    assert not outcome.incomplete


@needs_semgrep
def test_every_python_rule_fires_on_its_own_example() -> None:
    source = (RULE_TARGETS / "python.py").read_text()
    outcome = _scan([("python.py", source)])
    fired = {item.rule for item in outcome.findings}
    expected = {
        "python-sql-string-building",
        "python-eval-exec",
        "python-subprocess-shell-true",
        "python-os-system",
        "python-tls-verification-disabled",
        "python-hardcoded-signing-secret",
        "python-unsafe-html",
        "python-open-cors",
    }
    assert expected <= fired


@needs_semgrep
def test_every_javascript_rule_fires_on_both_examples() -> None:
    for name in ("javascript.js", "javascript.ts"):
        source = (RULE_TARGETS / name).read_text()
        outcome = _scan([(name, source)])
        fired = {item.rule for item in outcome.findings}
        assert {
            "js-sql-string-building",
            "js-eval-and-function-constructor",
            "js-shell-command",
            "js-tls-verification-disabled",
            "js-hardcoded-signing-secret",
            "js-unsafe-html",
            "js-open-cors",
        } <= fired, name


@needs_semgrep
def test_typescript_specific_syntax_is_parsed() -> None:
    outcome = _scan(
        [
            (
                "web/app.ts",
                "interface User {\n"
                "  id: number;\n"
                "}\n"
                "\n"
                "export function run(text: string): void {\n"
                "  eval(text);\n"
                "}\n",
            )
        ]
    )
    findings = _rules(outcome.findings, "js-eval-and-function-constructor")
    assert len(findings) == 1
    assert findings[0].line == 6


@needs_semgrep
def test_severity_comes_from_the_rule_metadata() -> None:
    outcome = _scan(
        [
            ("a.py", "import os\nos.system('ls')\n"),
            (
                "b.py",
                "from flask import Flask\nfrom flask_cors import CORS\n"
                "app = Flask(__name__)\nCORS(app)\n",
            ),
        ]
    )
    by_rule = {item.rule: item.severity for item in outcome.findings}
    assert by_rule["python-os-system"] is Severity.HIGH
    assert by_rule["python-open-cors"] is Severity.MEDIUM


@needs_semgrep
def test_files_that_are_not_code_are_not_scanned() -> None:
    outcome = _scan(
        [
            ("README.md", "eval(x)\nos.system('ls')\n"),
            ("data.json", '{"eval": "eval(x)"}\n'),
            ("app.py", "print('hello')\n"),
        ]
    )
    assert outcome.findings == []
    assert outcome.scanned_files == 1


@needs_semgrep
def test_a_target_ignore_file_cannot_hide_a_finding() -> None:
    """The target's own .semgrepignore and .gitignore are never copied."""
    outcome = _scan(
        [
            (".semgrepignore", "app.py\n"),
            (".gitignore", "app.py\n"),
            ("app.py", "import os\nos.system('ls')\n"),
        ]
    )
    assert len(_rules(outcome.findings, "python-os-system")) == 1


@needs_semgrep
def test_a_target_nosem_comment_cannot_hide_a_finding() -> None:
    outcome = _scan(
        [("app.py", "import os\nos.system('ls')  # nosemgrep\n")]
    )
    assert len(_rules(outcome.findings, "python-os-system")) == 1


@needs_semgrep
def test_a_rule_file_in_the_target_adds_no_rules() -> None:
    """Only ShipSafe's rules run, so a rule in the target is ignored."""
    outcome = _scan(
        [
            (
                "rules.yml",
                "rules:\n"
                "  - id: target-rule\n"
                "    languages: [python]\n"
                "    severity: ERROR\n"
                "    message: target\n"
                "    pattern: print(...)\n",
            ),
            ("app.py", "print('hello')\n"),
        ]
    )
    assert outcome.findings == []


@needs_semgrep
def test_metrics_and_the_version_check_are_switched_off() -> None:
    """The scanner must not contact Semgrep's servers."""
    import app.scanners.risky_code as module

    captured: dict[str, object] = {}

    class _Completed:
        returncode = 0
        stdout = json.dumps({"results": [], "errors": [], "paths": {"scanned": []}}).encode()
        stderr = b""

    def fake_run(command, **kwargs):
        captured["command"] = list(command)
        captured["env"] = kwargs.get("env") or {}
        return _Completed()

    original = module.subprocess.run
    module.subprocess.run = fake_run
    try:
        scan_risky_code([("app.py", "print('hello')\n")])
    finally:
        module.subprocess.run = original

    command = captured["command"]
    assert "--metrics=off" in command
    assert "--disable-version-check" in command
    environment = captured["env"]
    assert environment["SEMGREP_SEND_METRICS"] == "off"
    assert environment["SEMGREP_ENABLE_VERSION_CHECK"] == "0"


@needs_semgrep
def test_a_key_written_in_the_source_is_masked() -> None:
    outcome = _scan(
        [
            ("app/config.py", f'SIGNING_KEY = "{FAKE_KEY}"\n'),
            ("app/weak.py", f'API_KEY = "{WEAK_KEY}"\n'),
        ]
    )
    findings = _rules(outcome.findings, "python-hardcoded-signing-secret")
    assert len(findings) == 2
    for finding in findings:
        assert REDACTED in finding.masked_snippet
    rendered = " ".join(item.masked_snippet for item in outcome.findings)
    assert FAKE_KEY not in rendered
    assert WEAK_KEY not in rendered


@needs_semgrep
def test_a_constant_that_only_names_an_environment_variable_is_not_a_secret() -> None:
    """``AI_API_KEY_ENV = "AI_API_KEY"`` holds a variable's name, not a key.

    ShipSafe's own ``backend/app/config.py`` was reported twice for this. The
    value is the name the process looks up, so there is nothing to move to the
    environment and nothing to rotate.
    """
    source = (
        'AI_API_KEY_ENV = "AI_API_KEY"\n'
        'GEMINI_API_KEY_ENV = "GEMINI_API_KEY"\n'
        'AI_MODEL_ENV: str = "AI_MODEL"\n'
        "TOKEN_ENV = 'GITHUB_TOKEN'\n"
    )
    outcome = _scan([("app/config.py", source)])
    assert _rules(outcome.findings, "python-hardcoded-signing-secret") == []


@needs_semgrep
def test_a_real_value_in_a_constant_named_env_is_still_reported() -> None:
    """The exclusion is about the shape of the value, never about the name alone."""
    source = (
        'API_KEY_ENV = "hunter2hunter2"\n'
        'SECRET_ENV = "s3cr3t-value-not-a-name"\n'
        'AWS_KEY_ENV = "AKIAZXCVBNMASDFGHJKL"\n'
    )
    outcome = _scan([("app/config.py", source)])
    findings = _rules(outcome.findings, "python-hardcoded-signing-secret")
    assert [item.line for item in findings] == [1, 2]
    # The weak values are still masked in what the scanner returns.
    assert WEAK_KEY not in " ".join(item.masked_snippet for item in findings)


@needs_semgrep
def test_a_real_signing_secret_is_still_reported_next_to_an_env_name() -> None:
    outcome = _scan(
        [
            (
                "app/config.py",
                'AI_API_KEY_ENV = "AI_API_KEY"\n'
                f'SIGNING_KEY = "{WEAK_KEY}"\n'
                f'JWT_SECRET: str = "{FAKE_KEY}"\n',
            )
        ]
    )
    findings = _rules(outcome.findings, "python-hardcoded-signing-secret")
    assert [item.line for item in findings] == [2, 3]
    rendered = " ".join(item.masked_snippet for item in findings)
    assert WEAK_KEY not in rendered
    assert FAKE_KEY not in rendered


@needs_semgrep
def test_a_fingerprint_survives_the_line_moving() -> None:
    before = _scan([("app.py", "import os\nos.system('ls')\n")])
    after = _scan(
        [("app.py", "import os\nimport sys\n\n\nos.system('ls')\n")]
    )
    assert before.findings[0].fingerprint == after.findings[0].fingerprint
    assert before.findings[0].line == 2
    assert after.findings[0].line == 5


@needs_semgrep
def test_an_unparseable_file_makes_the_outcome_incomplete() -> None:
    outcome = _scan(
        [
            ("bad.js", "const = ;\nfunction (\n"),
            ("good.py", "import os\nos.system('ls')\n"),
        ]
    )
    # The readable file is still checked...
    assert len(_rules(outcome.findings, "python-os-system")) == 1
    # ...but part of the code was not parsed, so this is not a complete scan.
    assert outcome.incomplete is True
    assert outcome.unparsed_files >= 1
    assert any("could not be parsed" in note for note in outcome.notes)


@needs_semgrep
def test_no_files_means_no_run_and_no_failure() -> None:
    outcome = _scan([("README.md", "nothing to scan\n")])
    assert outcome.findings == []
    assert outcome.scanned_files == 0
    assert outcome.incomplete is False


@needs_semgrep
def test_binary_content_is_skipped() -> None:
    outcome = _scan([("app.py", "print('a')\x00print('b')\n")])
    assert outcome.findings == []
    assert outcome.scanned_files == 0


@needs_semgrep
def test_a_path_that_escapes_the_scan_directory_is_not_written() -> None:
    outcome = _scan(
        [
            ("../escape.py", "import os\nos.system('ls')\n"),
            ("app.py", "import os\nos.system('ls')\n"),
        ]
    )
    # Only the file that stayed inside the scan directory is checked.
    assert {item.file for item in outcome.findings} == {"app.py"}


def test_missing_semgrep_raises_instead_of_returning_nothing(monkeypatch) -> None:
    monkeypatch.setenv("SEMGREP_BIN", "/nonexistent/semgrep")
    with pytest.raises(RiskyCodeUnavailable):
        scan_risky_code([("app.py", "import os\nos.system('ls')\n")])


def test_a_configured_semgrep_that_does_not_exist_is_not_used(monkeypatch) -> None:
    monkeypatch.setenv("SEMGREP_BIN", "/nonexistent/semgrep")
    assert semgrep_executable() is None


def test_a_semgrep_that_answers_with_junk_raises(monkeypatch) -> None:
    import app.scanners.risky_code as module

    class _Completed:
        returncode = 0
        stdout = b"not json"
        stderr = b""

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _Completed())
    monkeypatch.setattr(module, "semgrep_executable", lambda: "/bin/true")
    with pytest.raises(RiskyCodeUnavailable):
        scan_risky_code([("app.py", "import os\nos.system('ls')\n")])


def test_a_semgrep_error_raises(monkeypatch) -> None:
    import app.scanners.risky_code as module

    document = {
        "results": [],
        "errors": [{"level": "error", "type": "SemgrepError", "message": "boom"}],
        "paths": {"scanned": []},
    }

    class _Completed:
        returncode = 0
        stdout = json.dumps(document).encode()
        stderr = b""

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _Completed())
    monkeypatch.setattr(module, "semgrep_executable", lambda: "/bin/true")
    with pytest.raises(RiskyCodeUnavailable):
        scan_risky_code([("app.py", "import os\nos.system('ls')\n")])


def test_a_semgrep_timeout_raises(monkeypatch) -> None:
    import app.scanners.risky_code as module

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="semgrep", timeout=1)

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(module, "semgrep_executable", lambda: "/bin/true")
    with pytest.raises(RiskyCodeUnavailable):
        scan_risky_code([("app.py", "import os\nos.system('ls')\n")])


def test_missing_rule_files_raise(monkeypatch) -> None:
    import app.scanners.risky_code as module

    monkeypatch.setattr(module, "rules_are_present", lambda: False)
    with pytest.raises(RiskyCodeUnavailable):
        scan_risky_code([("app.py", "import os\nos.system('ls')\n")])


def test_scanned_suffixes_cover_python_and_javascript() -> None:
    assert {".py", ".js", ".jsx", ".ts", ".tsx"} <= set(SCANNED_SUFFIXES)


@needs_semgrep
def test_code_inside_directories_semgrep_skips_by_default_is_still_checked() -> None:
    """Semgrep's own skip list drops these folders when a directory is passed.

    ShipSafe names every file on the command line instead, so nothing is
    dropped without ShipSafe knowing.
    """
    names = ("node_modules/pkg", "vendor/lib", "dist", "build", ".venv/lib", ".git/hooks")
    files = [(f"{name}/m.py", "import os\nos.system('ls')\n") for name in names]
    outcome = _scan(files)
    assert outcome.scanned_files == len(names)
    assert {item.file for item in outcome.findings} == {f"{name}/m.py" for name in names}
    assert not outcome.incomplete


@needs_semgrep
def test_a_file_semgrep_did_not_scan_makes_the_outcome_incomplete(monkeypatch) -> None:
    import app.scanners.risky_code as module

    document = {"results": [], "errors": [], "paths": {"scanned": []}}

    class _Completed:
        returncode = 0
        stdout = json.dumps(document).encode()
        stderr = b""

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: _Completed())
    monkeypatch.setattr(module, "semgrep_executable", lambda: "/bin/true")
    outcome = scan_risky_code([("app.py", "print('hello')\n")])
    assert outcome.incomplete is True
    assert any("was not checked" in note for note in outcome.notes)


@needs_semgrep
def test_typescript_declaration_and_module_files_are_read() -> None:
    """``.d.ts``, ``.mts`` and ``.cts`` must reach Semgrep.

    ``--experimental`` makes Semgrep skip all three silently and report them as
    not scanned, which forced ShipSafe to mark the whole scanner failed for a
    project that had nothing wrong with it.
    """
    files = [
        ("src/vite-env.d.ts", 'declare module "x" { export const a: string }\n'),
        ("src/types.d.ts", "declare const y: number;\n"),
        ("src/m.mts", 'import { exec } from "node:child_process";\nexec("ls");\n'),
        ("src/c.cts", 'import { exec } from "node:child_process";\nexec("ls");\n'),
    ]
    outcome = _scan(files)
    assert not outcome.incomplete
    assert outcome.unchecked_files == set()
    assert outcome.scanned_files == len(files)
    assert {item.file for item in _rules(outcome.findings, "js-shell-command")} == {
        "src/m.mts",
        "src/c.cts",
    }


@needs_semgrep
def test_a_regular_expression_exec_is_not_a_shell_command() -> None:
    outcome = _scan(
        [("src/parse.ts", "export const first = (re: RegExp, s: string) => re.exec(s);\n")]
    )
    assert _rules(outcome.findings, "js-shell-command") == []


@needs_semgrep
def test_a_sql_driver_exec_is_not_a_shell_command() -> None:
    outcome = _scan(
        [("src/db.ts", "export function run(db: any, sql: string) { db.exec(sql); }\n")]
    )
    assert _rules(outcome.findings, "js-shell-command") == []


@needs_semgrep
def test_a_child_process_receiver_is_still_a_shell_command() -> None:
    outcome = _scan(
        [
            (
                "src/run.ts",
                'import * as child_process from "child_process";\n'
                'child_process.exec("ls");\n',
            )
        ]
    )
    assert len(_rules(outcome.findings, "js-shell-command")) == 1
