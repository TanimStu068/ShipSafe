"""Rule-based fixes for secret findings, decided without any model.

A secret finding used to be refused outright, for two reasons that both still
hold:

- **A patch must never carry the value out of ShipSafe.** A unified diff shows
  the line it removes, so a patch that takes a secret out of a file would hand
  the value to whoever downloads it.
- **A model must never see the value.** Sending a leaked credential to a model
  would be a second leak.

So this module writes the fix itself, from fixed rules, and never asks a model.
It works on ShipSafe's own copy of the file, exactly like every other fix, and
the result still has to pass its rescan before it is offered.

What it can do, and nothing else:

- **In an example file** - a settings file written to be copied and filled in -
  the value is replaced with a clear placeholder. Nothing else on the line
  changes.
- **In source code** - a plain assignment of a written-out value in Python,
  JavaScript or TypeScript - the value is replaced with a read of an
  environment variable, and the line to add to ``.env.example`` is returned as
  text. Only a placeholder ever goes into ``.env.example``; the value never
  does.

What it will not do: anything else. A private key block, a password inside a
URL, a value that is not a plain assignment, a language it cannot rewrite, or a
file ShipSafe never edits. Those findings are reported as not fixable, with
short manual steps, and no "Fix with AI" button is offered for them.

The value itself is never printed, logged, stored or returned. The diff that
leaves ShipSafe has every secret replaced with the redaction marker, so it can
be read on screen but not applied; the real change is in the fixed ZIP and in
the whole-project download.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .masking import REDACTED
from .models import ScannerName
from .paths import EXAMPLE, classify_path
from .scanners.private_keys import KEY_RULES, key_blocks
from .scanners.risky_code import QUOTED_VALUE, SECRET_BEARING_RULES
from .scanners.secrets import (
    EXAMPLE_PLACEHOLDER_RULE,
    secret_values_in_line,
    secret_values_in_text,
)

# The placeholder a real value in an example file is replaced with. It is one
# of the values ShipSafe's own rules already recognise as a placeholder, so the
# rescan of the change cannot report the same line again.
EXAMPLE_PLACEHOLDER = "change-me"

# The wording shown once after any secret fix. A clean rescan proves the value
# is out of the file; it proves nothing about the provider or about Git history.
ROTATE_NOTICE = (
    "Change this password or key at its provider. It may still be in Git history."
)

# The one wording used whenever ShipSafe refuses to touch a private key block,
# whether a key rule reported it or another rule landed on a key line.
PRIVATE_KEY_REFUSAL = (
    "A private key block is never rewritten by ShipSafe. Remove the key "
    "from the file and rotate it where it came from."
)

# Only these languages are rewritten. Anything else is left to the reader,
# because a rewrite ShipSafe cannot check is worse than no rewrite.
PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
JAVASCRIPT_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})

# A plain assignment of a written-out value, with or without a type annotation -
# the risky-code rule reports both. Anything more complicated - a call, a
# concatenation, a value inside a URL - is not rewritten.
PYTHON_ASSIGNMENT = re.compile(
    r"^(?P<indent>\s*)(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P<annotation>\s*:\s*[^=]*?)?\s*=\s*"
    r"(?P<quote>[\"'])(?P<value>[^\"']*)(?P=quote)\s*$"
)
JAVASCRIPT_ASSIGNMENT = re.compile(
    r"^(?P<indent>\s*)(?P<keyword>const|let|var)?\s*"
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?P<quote>[\"'])(?P<value>[^\"']*)(?P=quote)\s*(?P<semicolon>;?)\s*$"
)
# An assignment in a settings file, with or without ``export``.
ENV_ASSIGNMENT = re.compile(
    r"^(?P<prefix>\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*)"
    r"(?P<value>[^\s#\"']+)(?P<rest>.*)$"
)

_IMPORT_OS = re.compile(r"^\s*(?:import\s+os\b|from\s+os\s+import\b)", re.MULTILINE)
_FUTURE_IMPORT = re.compile(r"^\s*from\s+__future__\s+import\b")

MAX_MANUAL_STEPS = 4
# How many lines below the one a finding names are read to see whether its
# value is written across several lines.
MAX_CONTINUATION_LINES = 8


def is_placeholder_finding(finding: dict[str, Any]) -> bool:
    """True when this finding is only a labelled placeholder in an example file.

    There is nothing to fix: the value already says "put yours here", so no rule
    should rewrite it and no button should be offered for it.
    """
    return str(finding.get("rule", "")) == EXAMPLE_PLACEHOLDER_RULE


def is_key_finding(finding: dict[str, Any]) -> bool:
    """True when this finding is about a private key block.

    A key block is never rewritten by a rule and never shown to a model,
    whether it is a real key or only a placeholder.
    """
    return str(finding.get("rule", "")) in KEY_RULES


def is_secret_finding(finding: dict[str, Any]) -> bool:
    """True when this finding is about a secret value, whoever reported it.

    The secrets scanner reports most of them, and the risky-code scanner reports
    a signing key written in the source. Both are about a secret value, so
    neither may be sent to a model.
    """
    if str(finding.get("scanner", "")) == ScannerName.SECRETS.value:
        return True
    return str(finding.get("rule", "")) in SECRET_BEARING_RULES


class SecretFixUnavailable(Exception):
    """A secret finding ShipSafe will not rewrite, with a message safe to show."""


@dataclass(frozen=True)
class SecretFixOption:
    """Whether one secret finding can be fixed by a rule, and what to do if not."""

    fixable: bool
    kind: str = ""
    reason: str = ""
    word: str = "password"
    manual_steps: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "fixable": self.fixable,
            "kind": self.kind,
            "reason": self.reason,
            "word": self.word,
            "manual_steps": list(self.manual_steps),
        }


def secret_word(finding: dict[str, Any]) -> str:
    """The word the screen uses for this finding: ``password``, ``token`` or ``key``."""
    rule = str(finding.get("rule", "")).lower()
    if "token" in rule or rule == "jwt":
        return "token"
    if "key" in rule or "signing-secret" in rule:
        return "key"
    if rule == EXAMPLE_PLACEHOLDER_RULE:
        # The rule name says nothing about the value, so the name on the line
        # decides which word the screen uses.
        name = str(finding.get("masked_snippet", "")).split("=", 1)[0].lower()
        if "token" in name:
            return "token"
        if "key" in name:
            return "key"
    snippet = str(finding.get("masked_snippet", "")).lower()
    if "token" in snippet:
        return "token"
    if re.search(r"\bkey\b|api[_-]?key|access[_-]?key", snippet):
        return "key"
    return "password"


def _manual_steps(path: str, word: str, example: bool) -> list[str]:
    steps = [ROTATE_NOTICE]
    if example:
        steps.append(
            f"Replace the {word} in {path} with a placeholder such as "
            f"{EXAMPLE_PLACEHOLDER}, and keep the real value outside the project."
        )
    else:
        steps.append(
            f"Read the {word} from an environment variable or a secret store "
            f"instead of writing it in {path}."
        )
        steps.append(
            f"Add only a placeholder for it to .env.example, and keep .env out of Git."
        )
    return steps[:MAX_MANUAL_STEPS]


def _line_of(text: str, line_number: int) -> str:
    lines = text.splitlines()
    if line_number < 1 or line_number > len(lines):
        raise SecretFixUnavailable("The line this finding names is not in the file any more.")
    return lines[line_number - 1]


def _env_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
    return cleaned if cleaned and not cleaned[0].isdigit() else f"_{cleaned}"


def _is_example_file(path: str) -> bool:
    return classify_path(path) == EXAMPLE


def _quoted_values(line: str) -> list[str]:
    """Every non-empty quoted literal on one line."""
    return [
        match.group("value")
        for match in QUOTED_VALUE.finditer(line)
        if match.group("value")
    ]


def _values_this_finding_is_about(line: str, path: str, rule: str) -> list[str]:
    """The values on this line that this finding is about.

    The secrets scanner recognises most of them. A risky-code signing-secret
    rule also reports a written-out value the secrets scanner does not
    recognise - a weak or non-random one - so for those rules the quoted
    literals on the line count as well. Nothing here is printed, stored or
    returned; the values are only ever compared.
    """
    values = list(secret_values_in_line(line, path))
    if rule in SECRET_BEARING_RULES:
        values.extend(_quoted_values(line))
    return values


def _holds_a_secret(line: str, path: str, rule: str) -> bool:
    return bool(_values_this_finding_is_about(line, path, rule))


def _value_is_written_across_lines(text: str, line_number: int) -> bool:
    """True when the assignment on this line continues onto the lines below.

    A value can be written as one string spread over several lines, so the line
    the finding names can hold no complete literal of its own. Rewriting one
    line of such a value would leave broken code, so it is refused - but with
    wording that says what is really wrong.
    """
    lines = text.splitlines()
    if not 1 <= line_number <= len(lines):
        return False
    statement = lines[line_number - 1]
    depth = statement.count("(") - statement.count(")")
    if depth <= 0 and not statement.rstrip().endswith("="):
        return False
    for following in lines[line_number : line_number + MAX_CONTINUATION_LINES]:
        if _quoted_values(following):
            return True
        depth += following.count("(") - following.count(")")
        if depth <= 0:
            break
    return False


def _line_holds_key_material(text: str, line_number: int) -> bool:
    """True when this line belongs to a private key block in the whole file.

    A block spans lines and a key written in one string keeps its whole body on
    the header's line, so the whole text is read rather than the one line.
    """
    return any(
        block.line_number <= line_number <= block.end_line_number
        for block in key_blocks(text)
    )


def _value_is_the_whole_secret(value: str, line: str, path: str, rule: str) -> bool:
    """True when the rewritten value is exactly what ShipSafe flagged.

    A line such as ``URL = "https://user:password@example.com/db"`` is a plain
    assignment, but the secret is only part of its value. Replacing the whole
    value with an environment read would throw the URL away, so such a line is
    refused instead.
    """
    recognised = secret_values_in_line(line, path)
    if value in recognised:
        return True
    if rule not in SECRET_BEARING_RULES:
        return False
    if any(item and item != value and item in value for item in recognised):
        # ShipSafe sees a narrower secret inside this value - a password inside
        # a URL, say - so replacing the whole value would throw the rest away.
        return False
    return value in _quoted_values(line)


def plan_secret_fix(finding: dict[str, Any], text: str) -> tuple[str, str, str]:
    """Return ``(new text, note, kind)`` for one secret finding, or raise.

    ``kind`` is ``example-placeholder`` or ``source-env``. Nothing here calls a
    model, and nothing here returns the value.
    """
    path = str(finding.get("file", ""))
    line_number = int(finding.get("line", 0) or 0)
    rule = str(finding.get("rule", ""))
    if not is_secret_finding(finding):
        raise SecretFixUnavailable("This finding is not a secret finding.")
    if is_key_finding(finding):
        raise SecretFixUnavailable(PRIVATE_KEY_REFUSAL)
    if is_placeholder_finding(finding):
        raise SecretFixUnavailable(
            "This value is only a placeholder in an example file, so there is "
            "nothing to fix."
        )
    line = _line_of(text, line_number)
    if _line_holds_key_material(text, line_number):
        # A signing-secret rule can land on a line that holds a key block. The
        # key is still never rewritten, whatever rule reported the line.
        raise SecretFixUnavailable(PRIVATE_KEY_REFUSAL)
    if not _holds_a_secret(line, path, rule):
        if rule in SECRET_BEARING_RULES and _value_is_written_across_lines(
            text, line_number
        ):
            raise SecretFixUnavailable(
                "This value is written across more than one line, so ShipSafe "
                "will not rewrite it."
            )
        raise SecretFixUnavailable(
            "The line this finding names no longer holds a value ShipSafe recognises."
        )

    if _is_example_file(path):
        match = ENV_ASSIGNMENT.match(line)
        if match is None:
            raise SecretFixUnavailable(
                "This line is not a plain setting, so ShipSafe will not rewrite it."
            )
        if not _value_is_the_whole_secret(match.group("value"), line, path, rule):
            raise SecretFixUnavailable(
                "Only part of this setting is the secret, so ShipSafe will not "
                "rewrite it."
            )
        replacement = f"{match.group('prefix')}{EXAMPLE_PLACEHOLDER}{match.group('rest')}"
        new_text = _with_line(text, line_number, replacement)
        note = (
            f"Replaced the value with the placeholder {EXAMPLE_PLACEHOLDER}. "
            "Written by ShipSafe's own rule; no model saw the value."
        )
        return new_text, note, "example-placeholder"

    suffix = Path(path).suffix.lower()
    if suffix in PYTHON_SUFFIXES:
        match = PYTHON_ASSIGNMENT.match(line)
        if match is None:
            raise SecretFixUnavailable(
                "This line is not a plain assignment, so ShipSafe will not rewrite it."
            )
        if not _value_is_the_whole_secret(match.group("value"), line, path, rule):
            raise SecretFixUnavailable(
                "Only part of this value is the secret, so ShipSafe will not "
                "rewrite the line."
            )
        variable = _env_name(match.group("name"))
        annotation = match.group("annotation") or ""
        replacement = (
            f"{match.group('indent')}{match.group('name')}{annotation} = "
            f"os.environ[\"{variable}\"]"
        )
        new_text = _with_line(text, line_number, replacement)
        new_text = _ensure_python_os_import(new_text)
        note = (
            f"Moved the value to the environment variable {variable}. "
            f"Add {variable}={EXAMPLE_PLACEHOLDER} to .env.example. "
            "Written by ShipSafe's own rule; no model saw the value."
        )
        return new_text, note, "source-env"

    if suffix in JAVASCRIPT_SUFFIXES:
        match = JAVASCRIPT_ASSIGNMENT.match(line)
        if match is None:
            raise SecretFixUnavailable(
                "This line is not a plain assignment, so ShipSafe will not rewrite it."
            )
        if not _value_is_the_whole_secret(match.group("value"), line, path, rule):
            raise SecretFixUnavailable(
                "Only part of this value is the secret, so ShipSafe will not "
                "rewrite the line."
            )
        variable = _env_name(match.group("name"))
        keyword = match.group("keyword") or ""
        head = f"{keyword} " if keyword else ""
        replacement = (
            f"{match.group('indent')}{head}{match.group('name')} = "
            f"process.env.{variable}{match.group('semicolon')}"
        )
        new_text = _with_line(text, line_number, replacement)
        note = (
            f"Moved the value to the environment variable {variable}. "
            f"Add {variable}={EXAMPLE_PLACEHOLDER} to .env.example. "
            "Written by ShipSafe's own rule; no model saw the value."
        )
        return new_text, note, "source-env"

    raise SecretFixUnavailable(
        "ShipSafe cannot rewrite this kind of file by rule, so it will not offer a change."
    )


def _with_line(text: str, line_number: int, replacement: str) -> str:
    lines = text.splitlines()
    lines[line_number - 1] = replacement
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _ensure_python_os_import(text: str) -> str:
    """Add ``import os`` when the rewrite needs it and it is not there yet.

    The import goes after any shebang, module docstring line or
    ``from __future__`` import, so a file that must keep those first still
    parses.
    """
    if _IMPORT_OS.search(text):
        return text
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        current = lines[index]
        stripped = current.strip()
        if not stripped or stripped.startswith("#") or _FUTURE_IMPORT.match(current):
            index += 1
            continue
        break
    lines.insert(index, "import os")
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _private_key_option(path: str, word: str) -> SecretFixOption:
    """The one answer for a finding about a private key block.

    A key is never rewritten by a rule and never shown to a model, so there is
    no button that could only fail - only what to do by hand.
    """
    return SecretFixOption(
        fixable=False,
        kind="private-key",
        reason=(
            "ShipSafe never rewrites a private key block, so there is no "
            "button here that could only fail."
        ),
        word=word,
        manual_steps=[
            ROTATE_NOTICE,
            f"Remove the key block from {path}.",
            "Make a new key where the old one came from and keep it outside "
            "the project, in an environment setting or a secret store.",
            "Add the key file to .gitignore.",
        ],
    )


def secret_fix_option(finding: dict[str, Any], text: str | None) -> SecretFixOption:
    """Whether this finding can be fixed by a rule, and the manual steps if not."""
    path = str(finding.get("file", ""))
    word = secret_word(finding)
    example = _is_example_file(path)
    if not is_secret_finding(finding):
        return SecretFixOption(fixable=True, word=word)
    if is_key_finding(finding):
        return _private_key_option(path, word)
    if text is not None and _line_holds_key_material(
        text, int(finding.get("line", 0) or 0)
    ):
        # Another rule reported a line that holds a key block. The key is still
        # never rewritten and never shown to a model, so no button is offered.
        return _private_key_option(path, word)
    if is_placeholder_finding(finding):
        return SecretFixOption(
            fixable=False,
            kind="example-placeholder",
            reason=(
                "This value only says to put your own password here, so nothing "
                "was leaked and there is nothing to change."
            ),
            word=word,
            manual_steps=[
                f"Leave the placeholder in {path} as it is.",
                f"Put your real {word} in your own copy of the settings and keep "
                "that copy out of Git.",
            ],
        )
    if text is None:
        return SecretFixOption(fixable=True, word=word)
    try:
        _, _, kind = plan_secret_fix(finding, text)
    except SecretFixUnavailable as error:
        return SecretFixOption(
            fixable=False,
            reason=str(error),
            word=word,
            manual_steps=_manual_steps(path, word, example),
        )
    return SecretFixOption(fixable=True, kind=kind, word=word)


def secrets_to_mask(finding: dict[str, Any], text: str) -> list[str]:
    """Every value that must never appear in a diff for this finding.

    The secrets scanner's own view of the file comes first, key material
    included. A risky-code signing-secret rule also reports a written-out value
    the secrets scanner does not recognise, so the quoted literals on that
    finding's line are added. The result is only ever used to mask a diff; the
    values are never printed, stored or returned.
    """
    path = str(finding.get("file", ""))
    rule = str(finding.get("rule", ""))
    values = list(secret_values_in_text(text, path))
    if rule in SECRET_BEARING_RULES:
        line_number = int(finding.get("line", 0) or 0)
        lines = text.splitlines()
        if 1 <= line_number <= len(lines):
            values.extend(_quoted_values(lines[line_number - 1]))
    return values


def mask_diff(diff: str, secrets: list[str]) -> str:
    """The diff with every secret value replaced, so it can be shown on screen."""
    masked = diff
    for secret in sorted({item for item in secrets if item}, key=len, reverse=True):
        masked = masked.replace(secret, REDACTED)
    return masked


__all__ = [
    "EXAMPLE_PLACEHOLDER",
    "MAX_MANUAL_STEPS",
    "ROTATE_NOTICE",
    "SecretFixOption",
    "SecretFixUnavailable",
    "is_placeholder_finding",
    "is_key_finding",
    "is_secret_finding",
    "mask_diff",
    "plan_secret_fix",
    "secret_fix_option",
    "secret_word",
    "secrets_to_mask",
]
