"""Risky-code scanner: ShipSafe's own Semgrep rules for Python and JavaScript.

Blueprint section 3. Only the rules in ``backend/app/rules`` run. Nothing from
the scanned project is used to decide what is scanned or what is reported:

- The scanned files are copied into a temporary directory that ShipSafe owns.
  The target's ``.semgrepignore``, ``.gitignore`` and ``.git`` are not copied,
  and the scan runs with ``--no-git-ignore`` and ``--novcs``.
- The only ``--config`` is ShipSafe's own rule directory, so a rule file in the
  target cannot add rules.
- ``--disable-nosem`` is passed, so a ``nosemgrep`` comment in the target
  cannot hide a finding.
- ``--metrics=off`` and ``--disable-version-check`` are passed, so Semgrep does
  not contact its servers.

If Semgrep cannot run, cannot be found, times out or answers with something
unexpected, the scanner raises ``RiskyCodeUnavailable``. The scan then marks the
scanner failed, and the verdict becomes "Scan incomplete" rather than clean.

Semgrep only reads files. ShipSafe never runs the scanned code and never
installs its packages.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..masking import mask_snippet
from ..models import Finding, ScannerName, ScannerCoverage, Severity, make_fingerprint
from .secrets import secret_values_in_text

logger = logging.getLogger("shipsafe.risky_code")

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
RULES_FILES = ("python.yml", "javascript.yml")

# Extensions the rules can match. A file with another extension is not copied
# into the scan directory, so the scanner is not slowed by unrelated content.
SCANNED_SUFFIXES = frozenset(
    {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
)

# TypeScript extensions Semgrep's experimental engine skips without a word. It
# reports them as not scanned, which would make ShipSafe mark the whole scanner
# failed for a project that has nothing wrong with it. They are written into
# ShipSafe's own temporary directory under a `.ts` name and mapped back to their
# real path, so only the name changes - the bytes are the scanned file's own.
REWRITTEN_SUFFIXES = frozenset({".d.ts", ".mts", ".cts"})

MAX_SCANNED_FILES = 5000
MAX_SEMGREP_SECONDS = 45
MAX_SNIPPET_LINES = 4000

SEVERITY_BY_LABEL = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}
FALLBACK_SEVERITY = Severity.MEDIUM

# A rule that reports a key written in the source must never show the key.
# The secrets scanner only masks values that look random, so the value of a
# weak key would otherwise reach the API, the database and the screen.
SECRET_BEARING_RULES = frozenset(
    {"python-hardcoded-signing-secret", "js-hardcoded-signing-secret"}
)
QUOTED_VALUE = re.compile(r"""(["'])(?P<value>.{1,})\1""")


class RiskyCodeUnavailable(Exception):
    """Raised when Semgrep could not check the code, for any reason."""


@dataclass
class RiskyCodeOutcome:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # ShipSafe's own one-line reason the scanner could not check everything, or
    # None when it did. Never text from the scanned project or from Semgrep.
    failure_reason: str | None = None
    scanned_files: int = 0
    unparsed_files: int = 0
    # Files the rules read completely, and files they did not. The comparison
    # uses these, so a finding that vanished because a file was not parsed is
    # never reported as fixed.
    checked_files: set[str] = field(default_factory=set)
    unchecked_files: set[str] = field(default_factory=set)
    # True when at least one file could not be parsed completely, so part of
    # the code was not checked. The findings are still returned; the caller
    # must not report the scan as complete.
    incomplete: bool = False


def semgrep_executable() -> str | None:
    """Path to the Semgrep binary, or None when it is not installed.

    ``SEMGREP_BIN`` wins, then a binary beside the running interpreter, then
    ``PATH``. ShipSafe never installs Semgrep as part of a scan.
    """
    configured = os.environ.get("SEMGREP_BIN")
    if configured:
        return configured if Path(configured).is_file() else None
    # The interpreter path is used as given: resolving it would follow the
    # venv's symlink out of the environment that owns the binary.
    beside = Path(os.path.abspath(sys.executable)).parent / "semgrep"
    if beside.is_file():
        return str(beside)
    return shutil.which("semgrep")


def rules_are_present() -> bool:
    return all((RULES_DIR / name).is_file() for name in RULES_FILES)


def scan_risky_code(
    files: list[tuple[str, str]], coverage: ScannerCoverage | None = None
) -> RiskyCodeOutcome:
    """Run ShipSafe's rules over ``(path, text)`` pairs and return findings.

    When ``coverage`` is given it records which files the rules read completely
    and which they did not, so a comparison can tell a real fix from a finding
    that vanished because the file was not parsed.
    """
    targets = [
        (path, text)
        for path, text in files
        if Path(path).suffix.lower() in SCANNED_SUFFIXES and "\x00" not in text
    ]
    if not targets:
        if coverage is not None:
            # No file in this scan is in scope for the risky-code rules, so
            # nothing here is "unchecked"; it was never in scope.
            coverage.checked_files.clear()
            coverage.unchecked_files.clear()
        return RiskyCodeOutcome()
    if len(targets) > MAX_SCANNED_FILES:
        raise RiskyCodeUnavailable("too many files for the risky-code scanner")
    if not rules_are_present():
        raise RiskyCodeUnavailable("ShipSafe's rule files are missing")
    executable = semgrep_executable()
    if executable is None:
        raise RiskyCodeUnavailable("semgrep is not installed")

    workdir = Path(tempfile.mkdtemp(prefix="shipsafe-semgrep-"))
    try:
        root = workdir / "target"
        root.mkdir()
        written: list[str] = []
        # Semgrep reads the path it is given to pick a language, and its
        # experimental engine has no language for `.d.ts`, `.mts` or `.cts`. It
        # reports those files as not scanned, which would make ShipSafe mark
        # the whole scanner failed for a project that has nothing wrong with
        # it. All three are TypeScript, so the file is written into ShipSafe's
        # own temporary directory under a `.ts` name and mapped back to its
        # real path here. Only the name changes: the bytes are the scanned
        # file's own.
        originals: dict[str, str] = {}
        claimed: set[str] = set()
        for path, text in targets:
            destination = root / path
            if not _is_inside(root, destination):
                continue
            if _needs_a_typescript_name(destination):
                destination = _typescript_name_for(destination, claimed)
            claimed.add(str(destination))
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding="utf-8", errors="replace")
            written.append(str(destination))
            originals[str(destination)] = path
        document = _run_semgrep(executable, root, written)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    outcome = _build_outcome(targets, document, written, originals)
    if outcome.incomplete:
        unread = len(outcome.unchecked_files)
        outcome.failure_reason = (
            f"{unread} file{'' if unread == 1 else 's'} could not be parsed, "
            "so part of the code was not checked."
        )
    if coverage is not None:
        coverage.checked_files.update(outcome.checked_files)
        coverage.unchecked_files.update(outcome.unchecked_files)
    return outcome


def _is_inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _needs_a_typescript_name(path: Path) -> bool:
    """True when Semgrep would skip this file because of its extension."""
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in REWRITTEN_SUFFIXES)


def _typescript_name_for(path: Path, claimed: set[str]) -> Path:
    """A `.ts` path inside the same directory, never already taken.

    The name is derived from the original and made unique, so a project that
    really has both ``db.ts`` and ``db.mts`` gets two separate files rather
    than one overwriting the other.
    """
    stem = path.name
    for suffix in sorted(REWRITTEN_SUFFIXES, key=len, reverse=True):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    candidate = path.with_name(f"{stem}__shipsafe__.ts")
    counter = 2
    while str(candidate) in claimed:
        candidate = path.with_name(f"{stem}__shipsafe{counter}__.ts")
        counter += 1
    return candidate


def _run_semgrep(
    executable: str, root: Path, written: list[str]
) -> dict[str, object]:
    """Run Semgrep over the files ShipSafe wrote.

    Every file is named on the command line. Passing the directory instead
    would let Semgrep apply its own default skip list - which drops
    ``node_modules``, ``vendor``, ``dist``, ``build``, ``.venv`` and ``.git``
    - and would let a ``.semgrepignore`` in the scan directory hide a file.
    Naming the files avoids both, so nothing is skipped without ShipSafe
    knowing about it.
    """
    command = [
        executable,
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--no-rewrite-rule-ids",
        "--experimental",
        "--novcs",
        # Pins the project root to ShipSafe's own directory, so Semgrep looks
        # for .semgrepignore and .gitignore there (where there are none) and
        # never above it.
        "--project-root",
        str(root),
        "--config",
        str(RULES_DIR),
        "--json",
        "--quiet",
        *written,
    ]
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root.parent),
        "LANG": "C",
        # Belt and braces: these also keep Semgrep from phoning home.
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    try:
        completed = subprocess.run(
            command,
            env=environment,
            cwd=str(root.parent),
            capture_output=True,
            timeout=MAX_SEMGREP_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RiskyCodeUnavailable("semgrep took too long") from error
    except OSError as error:
        raise RiskyCodeUnavailable("semgrep could not be started") from error

    stdout = completed.stdout.decode("utf-8", errors="replace")
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise RiskyCodeUnavailable("semgrep did not answer with JSON") from error
    if not isinstance(document, dict):
        raise RiskyCodeUnavailable("semgrep answered with an unexpected shape")
    for entry in document.get("errors") or []:
        if isinstance(entry, dict) and entry.get("level") == "error":
            # The message can quote scanned content, so only the type is logged.
            logger.error("semgrep reported an error of type %s", entry.get("type"))
            raise RiskyCodeUnavailable("semgrep reported an error")
    return document


def _build_outcome(
    targets: list[tuple[str, str]],
    document: dict[str, object],
    written: list[str],
    originals: dict[str, str],
) -> RiskyCodeOutcome:
    texts = dict(targets)
    outcome = RiskyCodeOutcome()
    outcome.scanned_files = len(written)

    # A file ShipSafe wrote but Semgrep did not report as scanned was not
    # checked. That must never read as a clean result.
    reported = document.get("paths")
    scanned = reported.get("scanned") if isinstance(reported, dict) else None
    scanned_set = {item for item in scanned or [] if isinstance(item, str)}
    for absolute in written:
        relative = _original_path(absolute, originals)
        if relative is None:
            continue
        if absolute in scanned_set:
            outcome.checked_files.add(relative)
        else:
            outcome.unparsed_files += 1
            outcome.unchecked_files.add(relative)
            note = f"{relative} was not checked by the risky-code scanner."
            if note not in outcome.notes:
                outcome.notes.append(note)

    for entry in document.get("errors") or []:
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            continue
        relative = _original_path(path, originals)
        if relative is None:
            # Semgrep reports an error outside the scan directory. That is a
            # problem with the run itself, not with the scanned code.
            logger.error("semgrep reported a warning outside the scan directory")
            continue
        outcome.unparsed_files += 1
        # Semgrep reported a problem with this file, so it was not read
        # completely and a finding that vanished from it is not confirmed.
        outcome.unchecked_files.add(relative)
        outcome.checked_files.discard(relative)
        note = f"{relative} could not be parsed completely, so part of it was not checked."
        if note not in outcome.notes:
            outcome.notes.append(note)

    seen: set[tuple[str, str, int]] = set()
    for match in document.get("results") or []:
        if not isinstance(match, dict):
            continue
        finding = _finding_from_match(match, texts, originals)
        if finding is None:
            continue
        key = (finding.file, finding.rule, finding.line)
        if key in seen:
            continue
        seen.add(key)
        outcome.findings.append(finding)

    if outcome.unparsed_files:
        outcome.incomplete = True
        outcome.notes.append(
            "Some files could not be checked completely, so the risky-code scan is not complete."
        )
    return outcome


def _finding_from_match(
    match: dict[str, object], texts: dict[str, str], originals: dict[str, str]
) -> Finding | None:
    rule = match.get("check_id")
    path = match.get("path")
    start = match.get("start")
    extra = match.get("extra")
    if not isinstance(rule, str) or not isinstance(path, str):
        return None
    if not isinstance(start, dict) or not isinstance(extra, dict):
        return None
    line = start.get("line")
    if not isinstance(line, int) or line < 1:
        return None
    relative = _original_path(path, originals)
    if relative is None:
        return None

    metadata = extra.get("metadata")
    label = ""
    if isinstance(metadata, dict):
        value = metadata.get("shipsafe-severity")
        if isinstance(value, str):
            label = value.lower()
    severity = SEVERITY_BY_LABEL.get(label, FALLBACK_SEVERITY)
    message = extra.get("message")
    description = message if isinstance(message, str) else rule

    snippet = _snippet(texts.get(relative, ""), line, relative, rule)
    return Finding(
        scanner=ScannerName.RISKY_CODE,
        rule=rule,
        severity=severity,
        file=relative,
        line=line,
        masked_snippet=f"{snippet} — {description}" if snippet else description,
        fingerprint=make_fingerprint(
            # The masked line is the stable token, so a fingerprint survives the
            # line moving. It never holds a secret value.
            ScannerName.RISKY_CODE,
            rule,
            relative,
            snippet or f"{rule}:{line}",
        ),
    )


def _relative_path(raw: str) -> str | None:
    """Turn a Semgrep path back into the path the target used."""
    marker = "/target/"
    index = raw.rfind(marker)
    if index == -1:
        return None
    relative = raw[index + len(marker) :]
    return relative or None


def _original_path(raw: str, originals: dict[str, str]) -> str | None:
    """The scanned project's own path for a path inside the scan directory."""
    if raw in originals:
        return originals[raw]
    return _relative_path(raw)


def _snippet(text: str, line: int, path: str, rule: str) -> str:
    """The matched source line, trimmed, with any secret value masked.

    The whole text is examined, not just the matched line, because a private
    key block spans lines and a body line carries no header of its own.
    """
    lines = text.splitlines()
    if line > len(lines) or line > MAX_SNIPPET_LINES:
        return ""
    source = lines[line - 1]
    secrets = secret_values_in_text(text, path)
    if rule in SECRET_BEARING_RULES:
        secrets = secrets + [
            match.group("value") for match in QUOTED_VALUE.finditer(source)
        ]
    return mask_snippet(source, secrets)
