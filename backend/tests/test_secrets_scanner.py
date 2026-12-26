"""Tests for the secrets scanner and for masking.

The strongest requirement is blueprint section 8: a full secret must never
appear in a finding, in the database, in a log line or in an API response.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

import pytest

from app.masking import REDACTED, mask_snippet, redact
from app.models import ScannerName, Severity
from app.scan import run_scanners
from app.fetch import SourceFile, SourceTree
from app.scanners.secrets import looks_random, scan_secrets
from key_material import (
    generated_encrypted_key,
    generated_key,
    key_body_lines,
    key_in_one_string,
)

# Values used only in tests. They are fake and are never valid credentials.
FAKE_PASSWORD = "pw-" + "Ab3Cd9Ef2Gh8Ij1Kl5Mn7Op4Qr6St8"
FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_PRIVATE_KEY_HEADER = "-----BEGIN RSA PRIVATE KEY-----"
ALL_FAKE_SECRETS = [FAKE_PASSWORD, FAKE_AWS_KEY, FAKE_GITHUB_TOKEN]


def scan(files: dict[str, str]):
    return scan_secrets(list(files.items()))


# --- Detection -------------------------------------------------------------


def test_hardcoded_password_is_found_on_the_right_line() -> None:
    text = f"# comment\nimport os\n\nDB_PASSWORD = \"{FAKE_PASSWORD}\"\n"
    findings = scan({"app/config.py": text})
    assert len(findings) == 1
    assert findings[0].file == "app/config.py"
    assert findings[0].line == 4
    assert findings[0].rule == "hardcoded-secret"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].scanner is ScannerName.SECRETS


def test_committed_env_file_is_reported() -> None:
    findings = scan({".env": f"DATABASE_PASSWORD={FAKE_PASSWORD}\n"})
    assert len(findings) == 1
    assert findings[0].rule == "committed-env-secret"
    assert findings[0].line == 1


def test_aws_key_is_found_by_pattern() -> None:
    findings = scan({"deploy.sh": f"export KEY={FAKE_AWS_KEY}\n"})
    assert [item.rule for item in findings] == ["aws-access-key-id"]


def test_github_token_is_found_by_pattern() -> None:
    findings = scan({"ci.yml": f"token: {FAKE_GITHUB_TOKEN}\n"})
    assert [item.rule for item in findings] == ["github-token"]


def test_a_generated_private_key_block_is_critical() -> None:
    findings = scan({"id_rsa": generated_key()})
    assert findings[0].rule == "private-key-block"
    assert findings[0].severity is Severity.CRITICAL


def test_a_generated_private_key_in_one_string_is_critical() -> None:
    """The same key written with \\n between its parts is still a real key."""
    pem = generated_key()
    findings = scan({"app/config.py": f'KEY = "{key_in_one_string(pem)}"\n'})
    assert findings[0].rule == "private-key-block"
    assert findings[0].severity is Severity.CRITICAL


def test_a_generated_encrypted_private_key_is_critical() -> None:
    findings = scan({"id_rsa": generated_encrypted_key()})
    assert findings[0].rule == "private-key-block"
    assert findings[0].severity is Severity.CRITICAL


def test_a_real_key_in_a_test_file_is_still_critical() -> None:
    """Test folders are never skipped: a real key there is still a real key."""
    findings = scan({"backend/tests/test_keys.py": generated_key()})
    assert findings[0].rule == "private-key-block"
    assert findings[0].severity is Severity.CRITICAL


def test_a_placeholder_key_is_a_low_finding_and_is_not_hidden() -> None:
    findings = scan({"id_rsa": f"{FAKE_PRIVATE_KEY_HEADER}\nMIIEow...\n"})
    assert len(findings) == 1
    assert findings[0].rule == "private-key-placeholder"
    assert findings[0].severity is Severity.LOW


def test_a_key_header_on_its_own_is_a_low_finding() -> None:
    findings = scan({"id_rsa": f"{FAKE_PRIVATE_KEY_HEADER}\n"})
    assert [item.rule for item in findings] == ["private-key-placeholder"]
    assert findings[0].severity is Severity.LOW


def test_a_repetitive_body_is_a_placeholder_and_not_a_key() -> None:
    """A long body made of one repeated character cannot be key material."""
    body = "A" * 200
    findings = scan({"id_rsa": f"{FAKE_PRIVATE_KEY_HEADER}\n{body}\n"})
    assert [item.rule for item in findings] == ["private-key-placeholder"]


def test_no_key_material_reaches_a_finding() -> None:
    pem = generated_key()
    findings = scan({"id_rsa": pem})
    snippet = findings[0].masked_snippet
    for line in key_body_lines(pem):
        assert line not in snippet


def test_basic_auth_url_password_is_found() -> None:
    findings = scan({"notes.txt": "postgres://admin:sup3rSecretPass@db.internal/app\n"})
    assert [item.rule for item in findings] == ["basic-auth-url"]
    assert "sup3rSecretPass" not in findings[0].masked_snippet


def test_one_finding_per_secret_per_line() -> None:
    findings = scan({"app.py": f'AWS = "{FAKE_AWS_KEY}"\nTOKEN = "{FAKE_GITHUB_TOKEN}"\n'})
    assert len(findings) == 2
    assert {item.line for item in findings} == {1, 2}


def test_same_secret_twice_is_reported_twice_with_different_lines() -> None:
    text = f'KEY = "{FAKE_AWS_KEY}"\nOTHER = "{FAKE_AWS_KEY}"\n'
    findings = scan({"app.py": text})
    assert sorted(item.line for item in findings) == [1, 2]


# --- False alarms ----------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'password = "change-me"',
        'password = "your-password-here"',
        'token = "${GITHUB_TOKEN}"',
        'api_key = os.environ["API_KEY"]',
        'api_key = settings.api_key',
        'MAX_RETRIES = 5',
        'timeout = "abcdefghijklmnopqrstuvwxyz"',
        'TOKEN_URL = "https://example.test/oauth/token"',
        '# password = "' + FAKE_PASSWORD + '"',
        '',
    ],
)
def test_safe_lines_are_not_reported(line: str) -> None:
    assert scan({"app.py": line + "\n"}) == []


def test_placeholders_are_not_reported() -> None:
    assert scan({"app.py": 'password = "xxxxxxxxxxxx"\n'}) == []
    assert scan({"app.py": 'password = "<your-password>"\n'}) == []


def test_binary_content_is_not_scanned() -> None:
    assert scan({"blob.py": "\x00\x01binary"}) == []


def test_very_long_line_is_skipped() -> None:
    findings = scan({"app.py": "x = " + "a" * 5000 + f'"{FAKE_AWS_KEY}"\n'})
    assert findings == []


# --- Masking ---------------------------------------------------------------


def test_masked_snippet_never_contains_the_secret() -> None:
    findings = scan({"app/config.py": f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'})
    for finding in findings:
        for secret in ALL_FAKE_SECRETS:
            assert secret not in finding.masked_snippet
        assert REDACTED in finding.masked_snippet



def test_every_finding_on_a_line_masks_every_secret_on_that_line() -> None:
    """A stored snippet is returned by the API and shown on screen.

    Two secrets on one line produce two findings. Each snippet must mask both
    values, or the second finding's snippet carries the first secret in full.
    """
    line = f'AWS = "{FAKE_AWS_KEY}" and TOKEN = "{FAKE_GITHUB_TOKEN}"\n'
    findings = scan({"app.py": line})
    assert len(findings) == 2
    for finding in findings:
        for secret in (FAKE_AWS_KEY, FAKE_GITHUB_TOKEN):
            assert secret not in finding.masked_snippet


def test_no_secret_reaches_storage_when_two_secrets_share_a_line(
    tmp_path: Path,
) -> None:
    """The same guarantee, checked against what is actually written to disk."""
    from app.db import ScanStore
    from app.verdict import compute_verdict

    tree = SourceTree(
        source="zip",
        files=[
            SourceFile(
                "app.py",
                f'AWS = "{FAKE_AWS_KEY}" and TOKEN = "{FAKE_GITHUB_TOKEN}"\n',
            )
        ],
    )
    result = run_scanners(tree)
    store = ScanStore(tmp_path / "scan.db")
    try:
        store.create_scan(
            source=result.source,
            status="complete",
            verdict=compute_verdict(result.findings, result.scanner_states, 0),
            findings=result.findings,
            scanner_states=result.scanner_states,
            skipped_files=0,
            notes=result.notes,
        )
        raw = sqlite3.connect(tmp_path / "scan.db")
        try:
            dump = "\n".join(raw.iterdump())
        finally:
            raw.close()
    finally:
        store.close()
    for secret in (FAKE_AWS_KEY, FAKE_GITHUB_TOKEN):
        assert secret not in dump

def test_masked_snippet_keeps_the_variable_name() -> None:
    findings = scan({"app/config.py": f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'})
    assert findings[0].masked_snippet.startswith("DB_PASSWORD")


def test_masked_snippet_is_trimmed() -> None:
    long_line = f'PASSWORD = "{FAKE_PASSWORD}"  # ' + "x" * 500
    findings = scan({"app.py": long_line + "\n"})
    assert len(findings[0].masked_snippet) <= 200


def test_fingerprint_does_not_contain_the_secret() -> None:
    findings = scan({"app/config.py": f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'})
    for finding in findings:
        for secret in ALL_FAKE_SECRETS:
            assert secret not in finding.fingerprint


def test_redact_handles_overlapping_secrets() -> None:
    text = f"value={FAKE_PASSWORD} and {FAKE_AWS_KEY}"
    masked = redact(text, [FAKE_PASSWORD, FAKE_AWS_KEY])
    assert FAKE_PASSWORD not in masked
    assert FAKE_AWS_KEY not in masked
    assert masked.count(REDACTED) == 2


def test_redact_ignores_empty_secrets() -> None:
    assert redact("hello", ["", None]) == "hello"  # type: ignore[list-item]


def test_mask_snippet_strips_whitespace() -> None:
    assert mask_snippet("   a = 1   ", []) == "a = 1"


# --- Randomness check ------------------------------------------------------


def test_randomness_check_accepts_random_values() -> None:
    assert looks_random(FAKE_PASSWORD) is True


@pytest.mark.parametrize(
    "value",
    ["short", "aaaaaaaaaaaaaaaaaaaaaaaa", "https://example.test/a/b/c/d/e", ""],
)
def test_randomness_check_rejects_ordinary_values(value: str) -> None:
    assert looks_random(value) is False


# --- No secret anywhere: findings, database, logs, response ---------------


def test_no_secret_in_findings_or_scan_result() -> None:
    tree = SourceTree(
        source="zip",
        files=[
            SourceFile("app/config.py", f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'),
            SourceFile(".env", f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n"),
            SourceFile("ci.yml", f"token: {FAKE_GITHUB_TOKEN}\n"),
        ],
    )
    result = run_scanners(tree)
    serialised = " ".join(
        [item.masked_snippet for item in result.findings]
        + [item.fingerprint for item in result.findings]
        + [item.file for item in result.findings]
        + result.notes
        + [result.source]
    )
    for secret in ALL_FAKE_SECRETS:
        assert secret not in serialised


def test_no_secret_in_logs(caplog: pytest.LogCaptureFixture) -> None:
    tree = SourceTree(
        source="zip",
        files=[SourceFile("app.py", f'PASSWORD = "{FAKE_PASSWORD}"\n')],
    )
    with caplog.at_level(logging.DEBUG, logger="shipsafe"):
        run_scanners(tree)
    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert logged  # the scan does log something
    for secret in ALL_FAKE_SECRETS:
        assert secret not in logged


def test_no_secret_in_database(tmp_path: Path) -> None:
    from app.db import ScanStore
    from app.verdict import compute_verdict

    tree = SourceTree(
        source="zip",
        files=[
            SourceFile("app/config.py", f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'),
            SourceFile(".env", f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n"),
        ],
    )
    result = run_scanners(tree)
    store = ScanStore(tmp_path / "scan.db")
    try:
        store.create_scan(
            source=result.source,
            status="complete",
            verdict=compute_verdict(result.findings, result.scanner_states, 0),
            findings=result.findings,
            scanner_states=result.scanner_states,
            skipped_files=0,
            notes=result.notes,
        )
        raw = sqlite3.connect(tmp_path / "scan.db")
        try:
            dump = "\n".join(raw.iterdump())
        finally:
            raw.close()
    finally:
        store.close()
    for secret in ALL_FAKE_SECRETS:
        assert secret not in dump


def test_no_secret_in_api_response(logged_in, tmp_path: Path) -> None:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app/config.py", f'DB_PASSWORD = "{FAKE_PASSWORD}"\n')
        archive.writestr(".env", f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n")
    response = logged_in.post(
        "/api/scans",
        files={"upload": ("demo.zip", buffer.getvalue(), "application/zip")},
    )
    assert response.status_code == 201, response.text
    body = response.text
    for secret in ALL_FAKE_SECRETS:
        assert secret not in body
    assert REDACTED in body
    assert response.json()["verdict"] == "Do not ship"


# --- Reading a secret from the environment is the fix, not a violation ------


@pytest.mark.parametrize(
    "line",
    [
        "const STUDENT_TOKEN = process.env.STUDENT_TOKEN;",
        "const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? '';",
        'const STUDENT_TOKEN = process.env["STUDENT_TOKEN"];',
        'const TOKEN = Deno.env.get("TOKEN");',
        "const TOKEN = import.meta.env.VITE_TOKEN;",
        'PASSWORD = os.environ["PASSWORD"]',
        'PASSWORD = os.environ.get("PASSWORD")',
        'password = os.getenv("PASSWORD")',
        'password = getenv("PASSWORD")',
        'const TOKEN = env["TOKEN"];',
        "const TOKEN = secrets.token;",
        'const TOKEN = vault.read("token");',
    ],
)
def test_reading_a_secret_from_the_environment_is_not_a_finding(line: str) -> None:
    """Otherwise no fix for the rule could ever pass its own rescan.

    Rewriting ``const TOKEN = "a-real-secret"`` to
    ``const TOKEN = process.env.TOKEN`` must remove the finding rather than
    introduce a new one.
    """
    assert scan_secrets([("app/config.ts", line)]) == []


@pytest.mark.parametrize(
    "line",
    [
        f'const STUDENT_TOKEN = "{FAKE_PASSWORD}";',
        "const STUDENT_TOKEN = aB3xK9mQ2wZ7pL4nR8tY1vC6;",
        f'const API_KEY = "{FAKE_AWS_KEY}";',
    ],
)
def test_a_real_secret_literal_is_still_reported(line: str) -> None:
    """The environment exemption must not weaken the rule.

    A literal, and a bare random word that could be one, are still reported.
    """
    findings = scan_secrets([("app/config.ts", line)])
    assert findings, f"a real secret must still be reported: {line}"


def test_fixing_a_hardcoded_secret_by_reading_the_environment_passes_its_rescan() -> None:
    """End to end: the fixed line removes the finding and adds no new one."""
    from app.fixes import _new_findings

    original = f'const STUDENT_TOKEN = "{FAKE_PASSWORD}";\nconst OTHER = 1;\n'
    fixed = "const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? '';\nconst OTHER = 1;\n"

    def tree(text: str) -> SourceTree:
        return SourceTree(
            source="zip", files=[SourceFile(path="app/config.ts", text=text)]
        )

    before = run_scanners(tree(original))
    after = run_scanners(tree(fixed))

    assert before.findings, "the hard-coded secret must be reported before the fix"
    assert not _new_findings(before.findings, after.findings), (
        "reading the secret from the environment must not introduce a new finding"
    )


# --- A fallback literal beside an environment read is still a secret -------


FALLBACK_SECRET = "".join(("aB3xQ9zLm", "N7pRt2WvY4", "kJd6Hf8Gs1", "Eu5"))


@pytest.mark.parametrize(
    "line",
    [
        f'const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? "{FALLBACK_SECRET}";',
        f'const STUDENT_TOKEN = process.env.STUDENT_TOKEN || "{FALLBACK_SECRET}";',
        f'const STUDENT_TOKEN = getenv("X") or "{FALLBACK_SECRET}";',
        f'const STUDENT_TOKEN = secrets.token_hex(32) ?? "{FALLBACK_SECRET}";',
        f'const STUDENT_TOKEN = os.environ.get("T", "{FALLBACK_SECRET}");',
    ],
)
def test_a_fallback_literal_beside_an_environment_read_is_still_reported(line: str) -> None:
    """Reading the environment is the fix only when nothing is left beside it.

    ``process.env.TOKEN ?? "a-real-secret"`` still commits the secret, so the
    exemption for an environment read must not swallow it.
    """
    findings = scan_secrets([("app/config.ts", line)])
    assert findings, f"a fallback secret must still be reported: {line}"
    assert FALLBACK_SECRET not in findings[0].masked_snippet


@pytest.mark.parametrize(
    "line",
    [
        "const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? '';",
        'const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? "changeme";',
        'const STUDENT_TOKEN = os.environ.get("STUDENT_TOKEN", "");',
    ],
)
def test_an_environment_read_with_a_harmless_fallback_is_not_a_finding(line: str) -> None:
    assert scan_secrets([("app/config.ts", line)]) == []


def test_one_line_reports_a_fallback_secret_only_once() -> None:
    """The same committed value must not become two findings on one line."""
    line = f'const STUDENT_TOKEN = process.env.STUDENT_TOKEN ?? "{FALLBACK_SECRET}";'
    findings = scan_secrets([("app/config.ts", line)])
    assert len(findings) == 1


# --- A right-hand side that is code is not a committed secret ---------------


@pytest.mark.parametrize(
    "line",
    [
        "token: z.string().min(1),",
        "inputTokens: z.number().int(),",
        "studentToken: config.studentToken,",
        "secrets: z.array(secretSchema),",
        "prompt_tokens: z.number(),",
        "tokenSource: settings.tokenSource,",
        "const token = headerToken === null",
        "const token = headerToken ?? null",
        'const token = env["LABLENS_STUDENT_TOKEN"] ?? undefined',
    ],
)
def test_a_code_reference_is_not_a_hardcoded_secret(line: str) -> None:
    """A schema, a member read or a comparison commits no value.

    ``inputTokens: z.number().int()`` names something that holds a token count;
    nothing secret is written on that line. Reporting these filled a report with
    findings that no fix could ever remove.
    """
    assert scan_secrets([("app/types.ts", line)]) == []


@pytest.mark.parametrize(
    "value",
    [
        FAKE_PASSWORD,
        FAKE_AWS_KEY,
        FAKE_GITHUB_TOKEN,
        FALLBACK_SECRET,
        "Xq7Zp2Lm9Vt4Rb8Nk3Wc6Yh1Ds5Gf0Ja2Pe7Ui4Ol8Qz1",
        "npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    ],
)
def test_a_real_secret_is_still_reported_after_the_code_reference_check(
    value: str,
) -> None:
    """The exemption only applies to unquoted code, never to a written value."""
    findings = scan_secrets([("app/config.ts", f'const API_KEY = "{value}";\n')])
    assert findings, f"a real secret must still be reported: {value}"
    assert value not in findings[0].masked_snippet


def test_a_bare_random_word_that_could_be_a_secret_is_still_reported() -> None:
    """A bare value with no quotes is still examined, as before."""
    findings = scan_secrets([("app/config.py", f"TOKEN = {FAKE_PASSWORD}\n")])
    assert findings
