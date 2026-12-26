"""Tests for ShipSafe's rule-based handling of secret findings.

The four cases the task names:

- an obvious placeholder in an example file is labelled and is not a high
  leaked secret;
- a real-looking value in an example file stays high;
- a secret in source code is moved to an environment variable by a fixed rule,
  with no model asked and no value in anything the reader can see;
- a finding ShipSafe cannot rewrite by rule is refused, and the screen is told
  so before it offers a button that could only fail.

Nothing here contacts a model, and no test value is a real credential.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.fixes import STATUS_PASSED, STATUS_REJECTED, FixStore, generate_fix
from app.config import AiSettings
from app.fetch import SourceFile, SourceTree
from app.models import ScannerName
from app.scan import run_scanners
from app.scanners.secrets import EXAMPLE_PLACEHOLDER_RULE, scan_secrets
from app.secret_fix import (
    ROTATE_NOTICE,
    SecretFixUnavailable,
    is_secret_finding,
    plan_secret_fix,
    secret_fix_option,
    secret_word,
)
from conftest import TEST_PASSWORD
from key_material import generated_key, key_body_lines, key_in_one_string

# Values used only in tests. They are fake and are never valid credentials.
REAL_LOOKING = "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
FAKE_AWS_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"

NO_MODEL = AiSettings(base_url="", api_key="", model="")


def tree_with(files: dict[str, str]) -> SourceTree:
    return SourceTree(
        source="zip",
        files=[SourceFile(path=name, text=text) for name, text in files.items()],
    )


def record_of(finding) -> dict[str, Any]:
    data = dict(finding.as_dict())
    data["scanner"] = finding.scanner.value
    return data


# --- 1. a placeholder in an example file -----------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "change-me",
        "changeme",
        "your-password-here",
        "your_password_here",
        "<put-password-here>",
        "${GRAFANA_ADMIN_PASSWORD}",
        "replace_me",
        "REPLACE-ME",
        "xxxxxxxx",
    ],
)
def test_an_obvious_placeholder_in_an_example_file_is_labelled_not_high(value: str) -> None:
    findings = scan_secrets([(".env.example", f"GRAFANA_ADMIN_PASSWORD={value}\n")])
    assert [item.rule for item in findings] == [EXAMPLE_PLACEHOLDER_RULE]
    assert findings[0].severity.value == "low"


def test_a_short_placeholder_word_in_an_example_file_is_not_a_finding() -> None:
    """A value too short to be a secret at all is never reported, as before."""
    assert scan_secrets([(".env.example", "GRAFANA_ADMIN_PASSWORD=TODO\n")]) == []


def test_an_empty_value_in_an_example_file_is_not_a_finding() -> None:
    assert scan_secrets([(".env.example", "GRAFANA_ADMIN_PASSWORD=\n")]) == []


def test_the_label_never_carries_the_value() -> None:
    findings = scan_secrets([(".env.example", "GRAFANA_ADMIN_PASSWORD=your-password-here\n")])
    assert "your-password-here" not in json.dumps([item.as_dict() for item in findings])


def test_a_placeholder_in_a_real_env_file_is_still_not_a_secret() -> None:
    """Only example files get the label; a real .env behaves as before."""
    assert scan_secrets([(".env", "GRAFANA_ADMIN_PASSWORD=change-me\n")]) == []


def test_a_placeholder_in_source_code_is_still_not_a_secret() -> None:
    assert scan_secrets([("app/config.py", 'PASSWORD = "change-me"\n')]) == []


# --- 2. a real-looking value in an example file stays high ------------------


@pytest.mark.parametrize(
    "value",
    [
        "postgres",
        "admin123",
        "fuel_dev_password",
        REAL_LOOKING,
        "hunter2hunter2",
        "change-my-real-password-now",
    ],
)
def test_a_real_looking_value_in_an_example_file_stays_high(value: str) -> None:
    findings = scan_secrets([(".env.example", f"GRAFANA_ADMIN_PASSWORD={value}\n")])
    assert [item.rule for item in findings] == ["committed-env-secret"]
    assert findings[0].severity.value == "high"
    assert value not in findings[0].masked_snippet


def test_a_value_made_of_placeholder_words_but_long_enough_to_be_real_stays_high() -> None:
    """The word list is narrow: a value with any word outside it is never downgraded."""
    findings = scan_secrets([(".env.example", "GRAFANA_ADMIN_PASSWORD=change-me-sergei\n")])
    assert [item.rule for item in findings] == ["committed-env-secret"]
    assert findings[0].severity.value == "high"


# --- 3. a secret in source code is moved to an environment variable --------


def test_a_source_secret_is_rewritten_by_rule_and_no_model_is_asked() -> None:
    text = f'DB_PASSWORD = "{REAL_LOOKING}"\n'
    tree = tree_with({"app/config.py": text})
    finding = record_of(run_scanners(tree).findings[0])

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_PASSED
    assert result.secret_fix is True
    assert result.rotate_notice == ROTATE_NOTICE
    assert result.source == "rule"
    # The real change reads the environment and imports what it needs.
    assert 'DB_PASSWORD = os.environ["DB_PASSWORD"]' in result.applied_diff
    assert "import os" in result.applied_diff
    # Nothing the reader can see or download carries the value.
    assert REAL_LOOKING not in json.dumps(result.as_dict())
    assert "patch_url" not in result.as_dict()
    assert REAL_LOOKING not in result.diff


def test_a_javascript_source_secret_is_rewritten_by_rule() -> None:
    text = f'const apiKey = "{REAL_LOOKING}";\n'
    tree = tree_with({"app/config.js": text})
    secret = next(
        item for item in run_scanners(tree).findings if item.rule == "hardcoded-secret"
    )

    result = generate_fix(record_of(secret), tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_PASSED
    assert "const apiKey = process.env.APIKEY;" in result.applied_diff


def test_an_example_file_secret_is_replaced_with_a_placeholder_by_rule() -> None:
    tree = tree_with({".env.example": "GRAFANA_ADMIN_PASSWORD=postgres\nOTHER=1\n"})
    finding = record_of(run_scanners(tree).findings[0])

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_PASSED
    assert result.secret_fix is True
    assert "+GRAFANA_ADMIN_PASSWORD=change-me" in result.applied_diff
    # Only that one line changed.
    assert " OTHER=1" in result.applied_diff


def test_a_secret_fix_never_claims_the_leak_is_resolved() -> None:
    tree = tree_with({"app/config.py": f'DB_PASSWORD = "{REAL_LOOKING}"\n'})
    finding = record_of(run_scanners(tree).findings[0])
    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())
    text = json.dumps(result.as_dict()).lower()
    assert "is safe" not in text
    assert "is secure" not in text
    assert "resolved" not in text
    assert "leak is" not in text
    # The rotate notice is the only thing said about the leak, and it appears once.
    assert result.as_dict()["rotate_notice"] == ROTATE_NOTICE


def test_the_original_tree_is_never_edited_by_a_secret_fix() -> None:
    text = f'DB_PASSWORD = "{REAL_LOOKING}"\n'
    tree = tree_with({"app/config.py": text})
    finding = record_of(run_scanners(tree).findings[0])
    generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())
    assert tree.files[0].text == text


# --- 4. a finding that cannot be fixed automatically -----------------------


def test_a_private_key_block_cannot_be_rewritten_by_rule() -> None:
    text = generated_key()
    tree = tree_with({"app/key.pem": text})
    finding = record_of(run_scanners(tree).findings[0])

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_REJECTED
    assert result.diff == ""
    assert "no model" not in result.reason.lower()


def test_a_value_inside_a_url_cannot_be_rewritten_by_rule() -> None:
    """The whole value is not the secret, so rewriting it would lose the URL."""
    tree = tree_with({"app/client.py": 'URL = "https://user:hunter2hunter2@example.com/db"\n'})
    findings = run_scanners(tree).findings
    assert findings, "the password inside the URL must still be reported"

    with pytest.raises(SecretFixUnavailable):
        plan_secret_fix(record_of(findings[0]), tree.files[0].text)


def test_a_secret_in_a_language_shipsafe_cannot_rewrite_is_refused() -> None:
    tree = tree_with({"app/config.rb": f'password = "{REAL_LOOKING}"\n'})
    findings = run_scanners(tree).findings
    assert findings

    with pytest.raises(SecretFixUnavailable):
        plan_secret_fix(record_of(findings[0]), tree.files[0].text)


def test_an_unfixable_finding_reports_manual_steps_and_no_button() -> None:
    tree = tree_with(
        {"app/key.pem": generated_key()}
    )
    finding = record_of(run_scanners(tree).findings[0])

    option = secret_fix_option(finding, tree.files[0].text)

    assert option.fixable is False
    assert option.word == "key"
    assert option.reason
    assert ROTATE_NOTICE in option.manual_steps
    assert 1 < len(option.manual_steps) <= 4


def test_a_fixable_finding_reports_no_manual_steps() -> None:
    tree = tree_with({"app/config.py": f'DB_PASSWORD = "{REAL_LOOKING}"\n'})
    finding = record_of(run_scanners(tree).findings[0])

    option = secret_fix_option(finding, tree.files[0].text)

    assert option.fixable is True
    assert option.manual_steps == []


def test_a_finding_that_is_not_about_a_secret_is_left_to_the_agent() -> None:
    tree = tree_with(
        {
            "app/report.py": (
                "import subprocess\n"
                "\n"
                "\n"
                "def export(filename):\n"
                '    return subprocess.check_output("tar " + filename, shell=True)\n'
            )
        }
    )
    finding = record_of(run_scanners(tree).findings[0])
    assert is_secret_finding(finding) is False
    assert secret_fix_option(finding, tree.files[0].text).fixable is True


# --- a labelled placeholder is never offered a button ----------------------


def test_a_labelled_placeholder_is_never_offered_a_fix() -> None:
    """Nothing was leaked, so there is nothing for a rule to rewrite."""
    tree = tree_with({".env.example": "GRAFANA_ADMIN_PASSWORD=change-me\n"})
    finding = record_of(run_scanners(tree).findings[0])
    assert finding["rule"] == EXAMPLE_PLACEHOLDER_RULE

    option = secret_fix_option(finding, tree.files[0].text)

    assert option.fixable is False
    assert option.kind == "example-placeholder"
    assert option.manual_steps
    # No leaked value, so nothing is told to be changed at a provider.
    assert ROTATE_NOTICE not in option.manual_steps


def test_a_labelled_placeholder_is_refused_by_the_rule() -> None:
    tree = tree_with({".env.example": "GRAFANA_ADMIN_PASSWORD=change-me\n"})
    finding = record_of(run_scanners(tree).findings[0])

    with pytest.raises(SecretFixUnavailable):
        plan_secret_fix(finding, tree.files[0].text)


# --- a signing-secret rule reports values the secrets scanner does not -------


def _signing_finding(text: str, path: str, rule: str):
    """The risky-code signing-secret finding on ``text``."""
    tree = tree_with({path: text})
    matches = [item for item in run_scanners(tree).findings if item.rule == rule]
    assert matches, f"{rule} must report {path}"
    return tree, record_of(matches[0])


def test_a_weak_signing_secret_is_no_longer_refused_as_unrecognised() -> None:
    """The value is not random, so the secrets scanner does not see it - but the
    risky-code rule does, and the rule can rewrite it."""
    tree, finding = _signing_finding(
        'SIGNING_KEY = "not-random-at-all"\n',
        "app/config.py",
        "python-hardcoded-signing-secret",
    )

    option = secret_fix_option(finding, tree.files[0].text)
    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert option.fixable is True
    assert "no longer holds" not in option.reason
    assert result.status == STATUS_PASSED
    assert result.secret_fix is True
    # Nothing that leaves ShipSafe carries the value. The applied diff is the
    # internal copy used to build the fixed ZIP, and it is never serialised.
    assert "not-random-at-all" not in json.dumps(result.as_dict())
    assert "not-random-at-all" not in result.diff
    assert "applied_diff" not in result.as_dict()
    assert result.fix_id == ""


def test_an_annotated_signing_secret_is_rewritten_by_rule() -> None:
    tree, finding = _signing_finding(
        'SIGNING_KEY: str = "abcdefghijkl"\n',
        "app/config.py",
        "python-hardcoded-signing-secret",
    )

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_PASSED
    assert 'SIGNING_KEY: str = os.environ["SIGNING_KEY"]' in result.applied_diff
    assert "abcdefghijkl" not in json.dumps(result.as_dict())


def test_a_javascript_signing_secret_is_rewritten_by_rule() -> None:
    tree, finding = _signing_finding(
        'const SIGNING_KEY = "abcdefghijkl";\n',
        "app/config.js",
        "js-hardcoded-signing-secret",
    )

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_PASSED
    assert 'const SIGNING_KEY = process.env.SIGNING_KEY;' in result.applied_diff
    assert "abcdefghijkl" not in json.dumps(result.as_dict())


def test_a_signing_secret_inside_a_larger_expression_is_still_refused() -> None:
    """Only part of the expression is the secret, so rewriting the line would
    throw the rest away."""
    tree, finding = _signing_finding(
        'SECRET_VALUE = "abcdefgh" + "ijklmnop"\n',
        "app/config.py",
        "python-hardcoded-signing-secret",
    )

    option = secret_fix_option(finding, tree.files[0].text)

    assert option.fixable is False
    assert "plain assignment" in option.reason
    assert option.manual_steps


def test_a_signing_secret_rule_on_a_key_line_never_rewrites_the_key() -> None:
    """A header constant is a plain assignment, and it is still never rewritten
    because the line holds a private key block."""
    text = 'PRIVATE_KEY_HEADER = "-----BEGIN PRIVATE KEY-----"\n'
    tree, finding = _signing_finding(
        text, "app/keys.py", "python-hardcoded-signing-secret"
    )

    option = secret_fix_option(finding, text)
    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert option.fixable is False
    assert option.kind == "private-key"
    assert "private key" in option.reason.lower()
    assert result.status == STATUS_REJECTED
    assert result.diff == ""
    assert tree.files[0].text == text


def test_a_signing_secret_rule_on_a_one_string_key_is_refused() -> None:
    pem = generated_key()
    text = 'SIGNING_KEY = "' + key_in_one_string(pem) + '"\n'
    tree = tree_with({"app/keys.py": text})
    for finding in run_scanners(tree).findings:
        record = record_of(finding)
        option = secret_fix_option(record, text)
        result = generate_fix(record, tree, settings=NO_MODEL, store=FixStore())
        assert option.fixable is False, finding.rule
        assert result.status == STATUS_REJECTED, finding.rule
        assert result.diff == ""
    assert tree.files[0].text == text


def test_no_signing_secret_value_reaches_the_endpoint(logged_in: TestClient) -> None:
    report = scan_zip(logged_in, {"app/config.py": 'SIGNING_KEY = "not-random-at-all"\n'})
    finding = report["findings"][0]
    option = logged_in.get(f"/api/findings/{finding['id']}/fix-option").json()
    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    job = _wait_for_job(logged_in, started.json()["job_id"])

    assert job["result"]["status"] == STATUS_PASSED
    assert "not-random-at-all" not in json.dumps([report, option, job])

def test_a_labelled_placeholder_is_never_rewritten_by_generate_fix() -> None:
    tree = tree_with({".env.example": "GRAFANA_ADMIN_PASSWORD=change-me\n"})
    finding = record_of(run_scanners(tree).findings[0])

    result = generate_fix(finding, tree, settings=NO_MODEL, store=FixStore())

    assert result.status == STATUS_REJECTED
    assert result.diff == ""
    assert tree.files[0].text.endswith("change-me\n")


def test_the_endpoint_offers_no_fix_for_a_labelled_placeholder(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {".env.example": "GRAFANA_ADMIN_PASSWORD=change-me\n"})
    finding = report["findings"][0]
    assert finding["rule"] == EXAMPLE_PLACEHOLDER_RULE

    body = logged_in.get(f"/api/findings/{finding['id']}/fix-option").json()

    assert body["fixable"] is False
    assert body["kind"] == "example-placeholder"
    assert body["manual_steps"]


def test_the_fix_option_reports_how_a_fixable_finding_would_be_fixed() -> None:
    source = tree_with({"app/config.py": f'DB_PASSWORD = "{REAL_LOOKING}"\n'})
    example = tree_with({".env.example": f"DB_PASSWORD={REAL_LOOKING}\n"})

    assert secret_fix_option(
        record_of(run_scanners(source).findings[0]), source.files[0].text
    ).kind == "source-env"
    assert secret_fix_option(
        record_of(run_scanners(example).findings[0]), example.files[0].text
    ).kind == "example-placeholder"


# --- the word that matches the finding -------------------------------------


@pytest.mark.parametrize(
    ("rule", "snippet", "word"),
    [
        ("hardcoded-secret", 'DB_PASSWORD = "[REDACTED]"', "password"),
        ("github-token", "token: [REDACTED]", "token"),
        ("aws-access-key-id", "AWS_KEY = [REDACTED]", "key"),
        ("private-key-block", "[REDACTED]", "key"),
    ],
)
def test_the_word_matches_the_finding(rule: str, snippet: str, word: str) -> None:
    assert secret_word({"rule": rule, "masked_snippet": snippet}) == word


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


def test_the_fix_option_endpoint_requires_login(client: TestClient) -> None:
    assert client.get("/api/findings/whatever/fix-option").status_code == 401


def test_an_unknown_finding_has_no_fix_option(logged_in: TestClient) -> None:
    assert logged_in.get("/api/findings/does-not-exist/fix-option").status_code == 404


def test_the_endpoint_says_a_private_key_cannot_be_fixed(logged_in: TestClient) -> None:
    report = scan_zip(
        logged_in,
        {"app/key.pem": generated_key()},
    )
    response = logged_in.get(f"/api/findings/{report['findings'][0]['id']}/fix-option")
    assert response.status_code == 200
    body = response.json()
    assert body["fixable"] is False
    assert body["word"] == "key"
    assert ROTATE_NOTICE in body["manual_steps"]


def test_the_agent_endpoint_fixes_a_source_secret_without_a_model(
    logged_in: TestClient,
) -> None:
    """No AI key is configured for this run, and the fix still works."""
    report = scan_zip(logged_in, {"app/config.py": f'DB_PASSWORD = "{REAL_LOOKING}"\n'})
    finding = report["findings"][0]

    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    body = _wait_for_job(logged_in, started.json()["job_id"])

    assert body["status"] == "done"
    assert body["result"]["status"] == STATUS_PASSED
    assert body["result"]["secret_fix"] is True
    assert body["result"]["rotate_notice"] == ROTATE_NOTICE
    # One status, and the rotate notice once. Never a repeated refusal.
    assert REAL_LOOKING not in json.dumps(body)
    assert json.dumps(body).count(ROTATE_NOTICE) == 1


def test_the_agent_endpoint_fixes_an_example_secret_without_a_model(
    logged_in: TestClient,
) -> None:
    report = scan_zip(logged_in, {".env.example": "GRAFANA_ADMIN_PASSWORD=postgres\n"})
    finding = report["findings"][0]

    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    body = _wait_for_job(logged_in, started.json()["job_id"])

    assert body["result"]["status"] == STATUS_PASSED
    assert "+GRAFANA_ADMIN_PASSWORD=change-me" in body["result"]["diff"]
    assert "postgres" not in json.dumps(body)


def test_the_agent_endpoint_refuses_a_private_key_and_offers_no_patch(
    logged_in: TestClient,
) -> None:
    report = scan_zip(
        logged_in,
        {"app/key.pem": generated_key()},
    )
    finding = report["findings"][0]

    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    body = _wait_for_job(logged_in, started.json()["job_id"])

    assert body["result"]["status"] == STATUS_REJECTED
    assert not body["result"].get("diff")
    assert "patch_url" not in body["result"]


def test_no_key_material_leaves_shipsafe_through_the_api(logged_in: TestClient) -> None:
    """The report, the fix option and the agent's answer carry no key body."""
    pem = generated_key()
    report = scan_zip(logged_in, {"app/key.pem": pem})
    finding = report["findings"][0]
    option = logged_in.get(f"/api/findings/{finding['id']}/fix-option").json()

    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    job = _wait_for_job(logged_in, started.json()["job_id"])

    everything = json.dumps([report, option, job])
    for line in key_body_lines(pem):
        assert line not in everything


def test_the_project_download_carries_a_secret_fix_and_leaves_the_report_alone(
    logged_in: TestClient,
) -> None:
    text = f'DB_PASSWORD = "{REAL_LOOKING}"\n'
    report = scan_zip(logged_in, {"app/config.py": text})
    finding = report["findings"][0]
    before = logged_in.get(f"/api/scans/{report['id']}").json()

    started = logged_in.post(f"/api/findings/{finding['id']}/agent")
    assert started.status_code == 202, started.text
    _wait_for_job(logged_in, started.json()["job_id"])

    state = logged_in.get(f"/api/scans/{report['id']}/project").json()
    assert state["available"] is True
    assert state["fixed_files"] == ["app/config.py"]

    downloaded = logged_in.get(f"/api/scans/{report['id']}/project.zip")
    assert downloaded.status_code == 200
    with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
        fixed = archive.read("app/config.py").decode("utf-8")
    assert 'DB_PASSWORD = os.environ["DB_PASSWORD"]' in fixed
    assert REAL_LOOKING not in fixed

    # The stored scan is never rewritten by a fix.
    after = logged_in.get(f"/api/scans/{report['id']}").json()
    assert after["counts"] == before["counts"]
    assert after["findings"] == before["findings"]


def test_two_findings_on_one_line_cannot_corrupt_the_project_download(
    logged_in: TestClient,
) -> None:
    """Both scanners report the same line, and both fixes are recorded."""
    text = f'SIGNING_TOKEN = "{REAL_LOOKING}"\n'
    report = scan_zip(logged_in, {"app/config.py": text})
    findings = [item for item in report["findings"] if item["file"] == "app/config.py"]
    assert len(findings) > 1, "the fixture must produce two findings on one line"

    for finding in findings:
        started = logged_in.post(f"/api/findings/{finding['id']}/agent")
        assert started.status_code == 202, started.text
        _wait_for_job(logged_in, started.json()["job_id"])

    downloaded = logged_in.get(f"/api/scans/{report['id']}/project.zip")
    assert downloaded.status_code == 200
    with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
        fixed = archive.read("app/config.py").decode("utf-8")

    assert 'SIGNING_TOKEN = os.environ["SIGNING_TOKEN"]' in fixed
    assert REAL_LOOKING not in fixed


def _wait_for_job(client: TestClient, job_id: str, timeout: float = 60.0) -> dict[str, Any]:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(f"/api/agent/{job_id}").json()
        if body["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("the agent job did not finish in time")
