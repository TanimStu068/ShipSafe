"""Secrets scanner: patterns plus a randomness check, with every value masked.

Blueprint section 3. Findings are built from a redacted snippet and a stable
token (the key or variable name), so the full value never reaches the Finding,
the database, the logs or the API response.

Rules that ShipSafe will not apply:
- A file's own configuration is not used. Only the patterns in this module run.
- ShipSafe scans current files only. It does not read Git history.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ..masking import mask_snippet
from ..models import Finding, ScannerName, ScannerCoverage, Severity, make_fingerprint

MAX_LINE_LENGTH = 4000
MIN_RANDOM_SECRET_LENGTH = 20
RANDOMNESS_THRESHOLD = 3.6

SECRET_WORD = (
    r"(?:secret|password|passwd|pwd|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|auth)"
)
NAME = r"[A-Za-z_][A-Za-z0-9_.-]*"
QUOTED_VALUE = r"[\"']([^\"'\s]{8,200})[\"']"
BARE_VALUE = r"([^\s#\"']{8,200})"

COMPILED_PATTERNS: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    (
        "private-key-block",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "aws-access-key-id",
        Severity.HIGH,
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github-token",
        Severity.HIGH,
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ),
    (
        "slack-token",
        Severity.HIGH,
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "google-api-key",
        Severity.HIGH,
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "stripe-secret-key",
        Severity.HIGH,
        re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    ),
    (
        "jwt",
        Severity.HIGH,
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "basic-auth-url",
        Severity.HIGH,
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]{6,})@", re.IGNORECASE),
    ),
)

# A generic assignment is only reported when the value looks random, so
# ordinary settings such as password = "change-me-later" are not flagged.
# The name may carry a prefix such as DATABASE_PASSWORD or DB_PASSWORD, so the
# secret word is matched anywhere inside the name rather than at a word start.
GENERIC_ASSIGNMENT = re.compile(
    rf"(?i)(?P<name>{NAME})\s*[:=]\s*(?:{QUOTED_VALUE}|{BARE_VALUE})"
)


# Reading the secret from the environment at run time is the fix for this rule,
# not a violation of it. Without this, rewriting
#
#     const TOKEN = "a-real-secret-value";
# to
#     const TOKEN = process.env.TOKEN;
#
# is itself reported as a hard-coded secret, so no fix for the rule can ever
# pass its own rescan.
#
# The list is deliberately narrow: only expressions that name an environment or
# a secret store. A value that is any other reference or a call is still
# examined by the entropy check below, so a real secret written as a bare word
# is still reported. Nothing here can match a literal.
#
# Matching the head of an expression is not enough on its own. The rest of the
# expression is examined too, because
#
#     const TOKEN = process.env.TOKEN ?? "a-real-secret-value";
#
# still commits a secret while reading like a fix.
# One expression that reads a secret from the environment or a secret store.
ENV_READ = r"""(?:
      process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]]+\])
    | (?:Deno|Bun)\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]]+\])
    | import\.meta\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]]+\])
    | os\.environ(?:\.get\([^)]*\)|\[[^\]]+\]|\.setdefault\([^)]*\))
    | os\.getenv\([^)]*\)
    | getenv\([^)]*\)
    | env\[[^\]]+\]
    | env\.get\([^)]*\)
    | (?:secrets|vault|secretstore|keyvault|credentials)\.[A-Za-z_][A-Za-z0-9_.]*
)"""
NON_LITERAL_VALUE = re.compile(rf"^{ENV_READ}[;,)]*$", re.VERBOSE)
# The same read at the start of the whole right-hand side, so a fallback that
# follows it without a space is still recognised as an environment read.
ENV_READ_HEAD = re.compile(rf"^\s*[:=]\s*{ENV_READ}", re.VERBOSE)
LITERAL_IN_EXPRESSION = re.compile(r"[\"']([^\"'\s]{8,200})[\"']")
# A secret-named assignment on its own, for a value GENERIC_ASSIGNMENT cannot
# capture because the value itself holds a quote - ``getenv("X") or "a-secret"``.
NAMED_ASSIGNMENT = re.compile(rf"(?i)(?P<name>{NAME})\s*[:=]")
ENV_FILE_ASSIGNMENT = re.compile(
    rf"(?i)^\s*(?:export\s+)?(?P<name>{NAME})\s*=\s*{BARE_VALUE}"
)

# A right-hand side that is code rather than a written-out value. An
# unquoted expression that reads a member, calls something, indexes, compares
# or falls back is a reference to something computed at run time, so nothing
# secret is committed on this line:
#
#     token: z.string().min(1),
#     studentToken: config.studentToken,
#     const token = headerToken === null
#
# Only unquoted values are examined. A quoted value is always a literal, so
# `const API_KEY = "Ab3..."` is still reported, and a real secret-shaped
# literal that happens to contain a dot or a bracket is still reported because
# the pattern requires an identifier to start it.
CODE_ACCESSOR = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\s*(?:\.|\(|\[)")
CODE_OPERATOR = re.compile(r"===|!==|==|!=|\?\?|\|\||&&|\bnull\b|\bundefined\b")

PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "change-me",
        "change_me",
        "example",
        "yourpassword",
        "your_password",
        "your-secret",
        "your_secret",
        "password",
        "secret",
        "placeholder",
        "dummy",
        "xxxxxxxx",
        "todo",
        "none",
        "null",
        "true",
        "false",
    }
)

CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".jsx", ".ts", ".tsx", ".rb", ".php", ".go", ".java", ".cs", ".sh", ".env"}
)


@dataclass(frozen=True)
class SecretCandidate:
    rule: str
    severity: Severity
    line_number: int
    secret: str
    stable_token: str


def secret_values_in_line(line: str, path: str = "") -> list[str]:
    """The secret values found on one source line.

    Another scanner can show a line that also holds a secret - for example a
    hard-coded signing key that is also risky code - so the values must be
    masked in that scanner's snippet too.
    """
    return [candidate.secret for candidate in _scan_line(line, _is_env_file(path))]


def secret_candidates_in_line(line: str, path: str = "") -> list[SecretCandidate]:
    """Every secret candidate on one source line, with the value still attached.

    The caller is responsible for masking. This exists for the history scan,
    which has to know whether a secret seen in an old commit is still present
    in the code today; the value is compared and then dropped.
    """
    return _scan_line(line, _is_env_file(path))


def scan_secrets(
    files: list[tuple[str, str]], coverage: ScannerCoverage | None = None
) -> list[Finding]:
    """Return masked findings for every secret found in ``(path, text)`` pairs.

    When ``coverage`` is given it records which files were read completely. A
    file is only "checked" when every line of it was examined, so a comparison
    can tell a real fix from a finding that vanished because part of the file
    was not looked at.
    """
    findings: list[Finding] = []
    for path, text in files:
        findings.extend(_scan_file(path, text, coverage))
    return findings


def _scan_file(
    path: str, text: str, coverage: ScannerCoverage | None = None
) -> list[Finding]:
    if not _looks_like_text_target(path, text):
        if coverage is not None:
            coverage.unchecked_files.add(path)
        return []
    is_env_file = _is_env_file(path)
    findings: list[Finding] = []
    complete = True
    for line_number, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE_LENGTH:
            # The line is too long to examine, so this file was not read
            # completely and a finding here cannot be confirmed as fixed.
            complete = False
            continue
        candidates = _scan_line(line, is_env_file)
        if not candidates:
            continue
        # Every secret on the line is masked in every finding for that line.
        # A snippet is stored, returned by the API and shown on screen, so one
        # finding's snippet must not carry another finding's value.
        line_secrets = [candidate.secret for candidate in candidates]
        for candidate in candidates:
            findings.append(
                Finding(
                    scanner=ScannerName.SECRETS,
                    rule=candidate.rule,
                    severity=candidate.severity,
                    file=path,
                    line=line_number,
                    masked_snippet=mask_snippet(line, line_secrets),
                    fingerprint=make_fingerprint(
                        ScannerName.SECRETS,
                        candidate.rule,
                        path,
                        candidate.stable_token,
                    ),
                )
            )
    if coverage is not None:
        if complete:
            coverage.checked_files.add(path)
        else:
            coverage.unchecked_files.add(path)
    return findings


def _looks_like_text_target(path: str, text: str) -> bool:
    if "\x00" in text:
        return False
    suffix = Path(path).suffix.lower()
    if suffix in CODE_EXTENSIONS:
        return True
    if _is_env_file(path):
        return True
    # Unknown extensions are scanned too, because a key can sit in a .yml or .txt.
    return len(text) < 5 * 1024 * 1024


def _is_env_file(path: str) -> bool:
    name = Path(path).name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _scan_line(line: str, is_env_file: bool) -> list[SecretCandidate]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    candidates: list[SecretCandidate] = []
    claimed: list[str] = []

    for rule, severity, pattern in COMPILED_PATTERNS:
        for match in pattern.finditer(line):
            secret = match.group(1) if match.groups() else match.group(0)
            if _is_placeholder(secret) or any(secret in claimed for claimed in claimed):
                continue
            claimed.append(secret)
            candidates.append(
                SecretCandidate(
                    rule=rule,
                    severity=severity,
                    line_number=0,
                    secret=secret,
                    stable_token=_token_for(rule, line),
                )
            )

    if is_env_file:
        env_match = ENV_FILE_ASSIGNMENT.search(line)
        if env_match and _name_is_secret(env_match.group("name")):
            value = env_match.group(2)
            if value and not _is_placeholder(value) and not _already_claimed(value, claimed):
                claimed.append(value)
                candidates.append(
                    SecretCandidate(
                        rule="committed-env-secret",
                        severity=Severity.HIGH,
                        line_number=0,
                        secret=value,
                        stable_token=env_match.group("name").lower(),
                    )
                )

    for match in GENERIC_ASSIGNMENT.finditer(line):
        name = match.group("name")
        if not _name_is_secret(name):
            continue
        value = match.group(2) or match.group(3)
        if not value or _is_placeholder(value):
            continue
        # An unquoted expression that reads a member, calls something or
        # compares is code, not a committed value.
        if _is_code_reference(value):
            continue
        # A right-hand side that starts by reading the secret from the
        # environment or a secret store is the fix for this rule, not a
        # violation of it - unless a literal secret still sits beside it, as in
        # a fallback. That literal is what was committed, so it is the value
        # that must be masked and reported.
        region = line[match.end("name") :]
        if ENV_READ_HEAD.match(region):
            literal = _literal_secret_after(region)
            if literal is None:
                continue
            value = literal
        elif not looks_random(value):
            continue
        if _already_claimed(value, claimed):
            continue
        claimed.append(value)
        candidates.append(
            SecretCandidate(
                rule="hardcoded-secret",
                severity=Severity.HIGH,
                line_number=0,
                secret=value,
                stable_token=name.lower(),
            )
        )
    # A quoted secret sitting in the rest of a secret-named assignment that the
    # pattern above could not capture, such as a fallback beside a call. The
    # literal is what was committed, so it is still reported. A value already
    # claimed above is skipped, so one line never gains a second copy of a
    # finding.
    for match in NAMED_ASSIGNMENT.finditer(line):
        name = match.group("name")
        if not _name_is_secret(name):
            continue
        literal = _literal_secret_after(line[match.end() :])
        if literal is None or _already_claimed(literal, claimed):
            continue
        claimed.append(literal)
        candidates.append(
            SecretCandidate(
                rule="hardcoded-secret",
                severity=Severity.HIGH,
                line_number=0,
                secret=literal,
                stable_token=name.lower(),
            )
        )
    return candidates


def _literal_secret_after(rest: str) -> str | None:
    """A secret-shaped literal still sitting in the rest of an expression.

    ``None`` means the expression holds nothing but the environment read, which
    is what the fix for this rule looks like.
    """
    for token in LITERAL_IN_EXPRESSION.findall(rest):
        if not _is_placeholder(token) and looks_random(token):
            return token
    return None


def _is_code_reference(value: str) -> bool:
    """True when an unquoted right-hand side is code, not a written-out value.

    This only ever applies to a value with no quotes in it. A bare word that
    could be a secret is still reported, so the check never hides a real
    committed secret.
    """
    if '"' in value or "'" in value:
        return False
    return bool(CODE_ACCESSOR.search(value) or CODE_OPERATOR.search(value))


def _already_claimed(value: str, claimed: list[str]) -> bool:
    return any(value in existing or existing in value for existing in claimed)


def _name_is_secret(name: str) -> bool:
    """True when a variable or key name contains a secret word."""
    return re.search(SECRET_WORD, name, re.IGNORECASE) is not None


def _token_for(rule: str, line: str) -> str:
    """A stable token that never contains the secret value."""
    token = _assignment_token(line)
    if token:
        return f"{rule}:{token}"
    return rule


def _assignment_token(line: str) -> str:
    match = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)", line)
    if not match:
        return ""
    return match.group(1).lower()


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in PLACEHOLDER_VALUES:
        return True
    if lowered.startswith(("your", "<", "${", "$")):
        return True
    if set(lowered) <= {"x", "*", "."} and len(lowered) >= 4:
        return True
    return False


def looks_random(value: str) -> bool:
    """Shannon entropy check for a candidate secret value."""
    if len(value) < MIN_RANDOM_SECRET_LENGTH:
        return False
    if value.startswith(("http://", "https://")):
        return False
    counts = Counter(value)
    length = len(value)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return entropy >= RANDOMNESS_THRESHOLD
