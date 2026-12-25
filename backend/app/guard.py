"""``shipsafe guard`` - a git pre-push hook that scans the commits being pushed.

The hook is installed by ``shipsafe guard install`` and runs ``shipsafe guard
check`` on every push. It reads what git is about to send - the tree of each
commit being pushed - and blocks the push when that tree holds a high or
critical finding that is new.

What "new" means here, in this order:

1. A finding whose fingerprint is listed in ``.shipsafe-baseline.json`` with a
   written reason was accepted on purpose and never blocks.
2. A finding that is already on the remote side of the ref is not new, so it
   does not block either.
3. Anything else is new. A new high or critical finding blocks the push.

The baseline is ShipSafe's own file, written by ``shipsafe guard ignore``. Every
entry must carry a reason; an entry without one is an error and blocks the push,
because an unexplained ignore is indistinguishable from a mistake.

A scan that did not finish - a scanner that failed, a skipped file, a tree that
could not be read - blocks the push as well. An unfinished scan is never read as
a clean result, so the guard fails closed.

ShipSafe reads the commits as data. Nothing in them is executed, no package is
installed, and no configuration or rule file from the repository is used to
decide what is scanned. The guard's own git commands run with the system and
global git configuration switched off.

Exit codes:

| Code | Meaning                                                        |
|------|----------------------------------------------------------------|
| 0    | The push may go ahead                                          |
| 1    | Blocked: a new high or critical finding                        |
| 2    | Blocked: the scan did not finish, so nothing was confirmed     |
| 3    | The command could not be run                                   |

``git push --no-verify`` skips this hook entirely. The GitHub Action is the
second gate and is not skipped by it.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .explanations import rule_help
from .gittree import TreeReadError, read_commit_tree
from .models import Finding, ScannerState
from .registries import NpmRegistry, OsvClient, PyPiRegistry
from .scan import run_scanners
from .verdict import BLOCKING_SEVERITIES, is_incomplete

GUARD_ALLOWED = 0
GUARD_BLOCKED_FINDINGS = 1
GUARD_BLOCKED_INCOMPLETE = 2
GUARD_CANNOT_RUN = 3

BASELINE_FILENAME = ".shipsafe-baseline.json"
BASELINE_VERSION = 1
HOOK_NAME = "pre-push"
HOOK_MARKER = "Installed by `shipsafe guard install`"
GIT_TIMEOUT_SECONDS = 60
# Every commit being pushed is scanned, so a secret added in one commit and
# removed in a later one still blocks: the history keeps it. A push larger
# than this is refused rather than partly checked, because a partly checked
# push must not read as a clean result.
MAX_COMMITS_SCANNED = 50

COMMIT_ID = re.compile(r"^[0-9a-f]{40}$")
ZERO_COMMIT = "0" * 40

BYPASS_NOTE = (
    "`git push --no-verify` bypasses this hook. "
    "The GitHub Action is the second gate and is not skipped by it."
)


class GuardError(Exception):
    """Something the guard could not do, with a message that is safe to show."""


# --- git --------------------------------------------------------------------


def _git_environment() -> dict[str, str]:
    """A hardened environment: no system or global git configuration."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/"),
        "LANG": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
    }


def run_git(repository: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Run one read-only git command inside ``repository``."""
    command = ["git", *arguments]
    try:
        return subprocess.run(
            command,
            cwd=str(repository),
            env=_git_environment(),
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:
        raise GuardError("git is not installed, so the commits being pushed cannot be read.") from error
    except subprocess.TimeoutExpired as error:
        raise GuardError("git took too long to answer, so the commits being pushed cannot be read.") from error


def find_repository(path: str | Path) -> Path:
    """The top level of the git repository that contains ``path``."""
    start = Path(path).resolve()
    completed = run_git(start, "rev-parse", "--show-toplevel")
    if completed.returncode != 0:
        raise GuardError(f"{start} is not inside a git repository.")
    top = completed.stdout.decode("utf-8", errors="replace").strip()
    if not top:
        raise GuardError("git did not report the top level of this repository.")
    return Path(top)


def hooks_directory(repository: Path) -> Path:
    """Where git looks for hooks, honouring ``core.hooksPath``."""
    completed = run_git(repository, "rev-parse", "--git-path", "hooks")
    if completed.returncode != 0:
        raise GuardError("git did not report where it keeps this repository's hooks.")
    raw = completed.stdout.decode("utf-8", errors="replace").strip()
    if not raw:
        raise GuardError("git did not report where it keeps this repository's hooks.")
    candidate = Path(raw)
    directory = candidate if candidate.is_absolute() else repository / candidate
    # The repository's own configuration chooses this path, so it is checked
    # before anything is written: the hook must land inside this repository or
    # inside the git directory it shares with its worktrees.
    common = run_git(repository, "rev-parse", "--git-common-dir")
    allowed = [repository.resolve()]
    if common.returncode == 0:
        common_raw = common.stdout.decode("utf-8", errors="replace").strip()
        if common_raw:
            common_path = Path(common_raw)
            if not common_path.is_absolute():
                common_path = repository / common_path
            allowed.append(common_path.resolve())
    resolved = directory.resolve()
    if not any(resolved.is_relative_to(root) for root in allowed):
        raise GuardError(
            "This repository's git configuration keeps its hooks outside the "
            "repository, so ShipSafe will not write a hook there. Unset "
            "core.hooksPath, or install the hook by hand."
        )
    return directory


# --- the hook ---------------------------------------------------------------


def hook_script(python_executable: str, package_parent: str) -> str:
    """The pre-push hook body.

    The interpreter and the directory that holds the ``app`` package are
    written in at install time, so the hook keeps working when the shell's
    ``PATH`` does not contain the environment ShipSafe was installed into.
    """
    return (
        "#!/bin/sh\n"
        f"# {HOOK_MARKER}. ShipSafe scans the commits being pushed and blocks a\n"
        "# new high or critical finding. An existing hook is never overwritten.\n"
        "# `git push --no-verify` bypasses this hook; the GitHub Action is the\n"
        "# second gate.\n"
        f"SHIPSAFE_GUARD_PYTHON={shlex.quote(python_executable)}\n"
        f"SHIPSAFE_GUARD_PATH={shlex.quote(package_parent)}\n"
        'PYTHONPATH="$SHIPSAFE_GUARD_PATH${PYTHONPATH:+:$PYTHONPATH}" \\\n'
        '  exec "$SHIPSAFE_GUARD_PYTHON" -m app.guard check\n'
    )


@dataclass(frozen=True)
class InstallResult:
    hook_path: Path
    baseline_path: Path
    baseline_created: bool


def install_hook(
    repository: Path,
    python_executable: str | None = None,
    package_parent: str | None = None,
) -> InstallResult:
    """Write the pre-push hook. An existing hook is never replaced."""
    baseline_path = repository / BASELINE_FILENAME
    if baseline_path.is_symlink():
        raise GuardError(
            f"{BASELINE_FILENAME} is a symbolic link, so ShipSafe will not write "
            "through it. Remove the link and run `shipsafe guard install` again."
        )
    directory = hooks_directory(repository)
    hook = directory / HOOK_NAME
    if hook.exists() or hook.is_symlink():
        raise GuardError(
            f"{hook} already exists, so ShipSafe did not overwrite it. "
            "Move it aside or merge the ShipSafe guard into it by hand, then run "
            "`shipsafe guard install` again."
        )
    directory.mkdir(parents=True, exist_ok=True)

    script = hook_script(
        python_executable or sys.executable,
        package_parent or str(Path(__file__).resolve().parent.parent),
    )
    try:
        # Exclusive create: a hook that appears between the check and the write
        # still wins, and ShipSafe never replaces it.
        with open(hook, "x", encoding="utf-8") as handle:
            handle.write(script)
    except FileExistsError as error:
        raise GuardError(
            f"{hook} already exists, so ShipSafe did not overwrite it."
        ) from error
    except OSError as error:
        raise GuardError(f"{hook} could not be written: {error.strerror}.") from error
    hook.chmod(hook.stat().st_mode | 0o111)

    created = False
    if not baseline_path.exists():
        write_baseline(baseline_path, [])
        created = True
    return InstallResult(hook_path=hook, baseline_path=baseline_path, baseline_created=created)


# --- the baseline -----------------------------------------------------------


@dataclass(frozen=True)
class BaselineIgnore:
    fingerprint: str
    reason: str
    rule: str = ""
    file: str = ""
    line: int = 0


@dataclass(frozen=True)
class Baseline:
    ignores: dict[str, BaselineIgnore] = field(default_factory=dict)


def _baseline_error(message: str) -> GuardError:
    return GuardError(f"{BASELINE_FILENAME}: {message}")


def parse_baseline(document: Any) -> Baseline:
    """Read a baseline document. Every ignore must carry a written reason."""
    if not isinstance(document, dict):
        raise _baseline_error("the file must hold a JSON object.")
    raw = document.get("ignores", [])
    if not isinstance(raw, list):
        raise _baseline_error("`ignores` must be a list.")

    ignores: dict[str, BaselineIgnore] = {}
    for position, entry in enumerate(raw, start=1):
        if not isinstance(entry, dict):
            raise _baseline_error(f"ignore {position} is not an object.")
        fingerprint = entry.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint.strip():
            raise _baseline_error(f"ignore {position} has no fingerprint.")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise _baseline_error(
                f"the ignore for {fingerprint.strip()} has no written reason. "
                "Every ignore needs one, so an accepted finding is never silent."
            )
        line = entry.get("line", 0)
        ignores[fingerprint.strip()] = BaselineIgnore(
            fingerprint=fingerprint.strip(),
            reason=reason.strip(),
            rule=str(entry.get("rule", "")),
            file=str(entry.get("file", "")),
            line=line if isinstance(line, int) else 0,
        )
    return Baseline(ignores=ignores)


def load_baseline(repository: Path) -> Baseline:
    """Read ``.shipsafe-baseline.json``. A missing file is an empty baseline."""
    path = repository / BASELINE_FILENAME
    if path.is_symlink():
        # A link would let a file outside the repository decide which findings
        # are accepted, so it is refused rather than followed.
        raise _baseline_error("the file is a symbolic link, so ShipSafe will not read it.")
    if not path.exists():
        return Baseline()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise _baseline_error("the file could not be read.") from error
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise _baseline_error("the file is not valid JSON.") from error
    return parse_baseline(document)


def write_baseline(path: Path, entries: Sequence[dict[str, Any]]) -> None:
    """Write the baseline through a fresh file, never through a link.

    ShipSafe's own file is replaced by moving a new file into place, so a link
    planted at this name can never receive the text.
    """
    if path.is_symlink():
        raise GuardError(
            f"{path.name} is a symbolic link, so ShipSafe will not write through it. "
            "Remove the link and run the command again."
        )
    document = {"shipsafe_baseline": BASELINE_VERSION, "ignores": list(entries)}
    text = json.dumps(document, indent=2) + "\n"
    mode = 0o644
    if path.is_file():
        mode = path.stat().st_mode & 0o777
    temporary = path.with_name(f".{path.name}.{os.getpid()}.shipsafe-tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(temporary, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if path.is_symlink():
            raise GuardError(
                f"{path.name} became a symbolic link, so ShipSafe will not write it."
            )
        os.replace(temporary, path)
    except BaseException:
        try:
            if not temporary.is_symlink():
                temporary.unlink()
        except OSError:
            pass
        raise


def add_ignore(
    repository: Path,
    fingerprint: str,
    reason: str,
    rule: str = "",
    file: str = "",
    line: int = 0,
) -> Path:
    """Record one accepted finding. The reason is required and must be written."""
    if not fingerprint.strip():
        raise GuardError("A fingerprint is required.")
    if not reason.strip():
        raise GuardError(
            "A written reason is required. An ignore without a reason is refused, "
            "so an accepted finding is never silent."
        )
    path = repository / BASELINE_FILENAME
    existing = load_baseline(repository)
    entries = [
        {
            "fingerprint": item.fingerprint,
            "rule": item.rule,
            "file": item.file,
            "line": item.line,
            "reason": item.reason,
        }
        for item in existing.ignores.values()
    ]
    entries = [entry for entry in entries if entry["fingerprint"] != fingerprint.strip()]
    entries.append(
        {
            "fingerprint": fingerprint.strip(),
            "rule": rule,
            "file": file,
            "line": line,
            "reason": reason.strip(),
        }
    )
    write_baseline(path, entries)
    return path


# --- what git is pushing ----------------------------------------------------


@dataclass(frozen=True)
class RefUpdate:
    local_ref: str
    local_commit: str
    remote_ref: str
    remote_commit: str


def parse_ref_updates(text: str) -> list[RefUpdate]:
    """Read the ``<local ref> <local sha> <remote ref> <remote sha>`` lines."""
    updates: list[RefUpdate] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 4:
            raise GuardError("git described the push in a way ShipSafe could not read.")
        local_ref, local_commit, remote_ref, remote_commit = parts
        for commit in (local_commit, remote_commit):
            if not COMMIT_ID.match(commit):
                raise GuardError("git sent a commit id ShipSafe could not read.")
        updates.append(
            RefUpdate(
                local_ref=local_ref,
                local_commit=local_commit,
                remote_ref=remote_ref,
                remote_commit=remote_commit,
            )
        )
    return updates


def commits_in_push(repository: Path, update: RefUpdate) -> list[str]:
    """The commits this ref would add to the remote, newest first."""
    revision = (
        update.local_commit
        if update.remote_commit == ZERO_COMMIT
        else f"{update.remote_commit}..{update.local_commit}"
    )
    completed = run_git(repository, "rev-list", revision)
    if completed.returncode != 0:
        raise GuardError(
            f"the commits for {update.local_ref} could not be read. "
            "Fetch the remote and push again."
        )
    commits = [
        line.strip()
        for line in completed.stdout.decode("utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    for commit in commits:
        if not COMMIT_ID.match(commit):  # pragma: no cover - git prints full ids
            raise GuardError("git listed a commit id ShipSafe could not read.")
    if len(commits) > MAX_COMMITS_SCANNED:
        raise GuardError(
            f"{len(commits)} commits would be pushed and ShipSafe scans at most "
            f"{MAX_COMMITS_SCANNED}. Push in smaller steps, so every commit is checked."
        )
    return commits


# --- scanning one commit ----------------------------------------------------


@dataclass
class TreeScan:
    findings: list[Finding]
    scanner_states: dict[str, ScannerState]
    skipped_files: int
    notes: list[str]

    @property
    def incomplete(self) -> bool:
        return is_incomplete(self.scanner_states, self.skipped_files)

    def reasons(self) -> list[str]:
        """Why this scan is not a complete result, in ShipSafe's own words."""
        reasons = list(self.notes)
        for name, state in sorted(self.scanner_states.items()):
            if state is not ScannerState.OK:
                reasons.append(f"The {name} scanner did not finish.")
        if self.skipped_files:
            reasons.append(f"{self.skipped_files} file(s) were skipped and not checked.")
        return reasons


def scan_commit(
    repository: Path,
    commit: str,
    npm: NpmRegistry | None = None,
    pypi: PyPiRegistry | None = None,
    osv: OsvClient | None = None,
) -> TreeScan:
    """Scan the tree of one commit, without running anything from it.

    The tree is read straight from git's object database. ``git archive`` is
    deliberately not used: it honours the repository's own ``.gitattributes``,
    so a file marked ``export-ignore`` would be left out of the archive and
    could be pushed without being scanned. Reading the objects means nothing in
    the repository can change what is scanned, and nothing is written to disk.
    """
    try:
        tree = read_commit_tree(repository, commit)
    except TreeReadError as error:
        raise GuardError(str(error)) from error

    result = run_scanners(tree, npm=npm, pypi=pypi, osv=osv)
    return TreeScan(
        findings=result.findings,
        scanner_states=result.scanner_states,
        skipped_files=result.skipped_files,
        notes=result.notes,
    )


# --- the decision -----------------------------------------------------------


@dataclass
class GuardResult:
    exit_code: int
    lines: list[str]

    @property
    def blocked(self) -> bool:
        return self.exit_code != GUARD_ALLOWED


def _format_finding(finding: Finding) -> list[str]:
    help_text = rule_help(finding.rule)
    return [
        f"  {finding.severity.value}  {finding.rule}  {finding.file}:{finding.line}",
        f"      {help_text.title}",
        f"      Fix: {help_text.fix}",
    ]


def check(
    path: str | Path = ".",
    ref_text: str = "",
    npm: NpmRegistry | None = None,
    pypi: PyPiRegistry | None = None,
    osv: OsvClient | None = None,
) -> GuardResult:
    """Decide whether the push described by ``ref_text`` may go ahead."""
    try:
        repository = find_repository(path)
        updates = parse_ref_updates(ref_text)
        baseline = load_baseline(repository)
    except GuardError as error:
        return GuardResult(
            GUARD_BLOCKED_INCOMPLETE,
            [
                "ShipSafe guard blocked this push: the guard could not read what is being pushed.",
                f"  {error}",
                "Nothing was confirmed, so this is not a clean result.",
                BYPASS_NOTE,
            ],
        )

    pushing = [update for update in updates if update.local_commit != ZERO_COMMIT]
    if not pushing:
        return GuardResult(
            GUARD_ALLOWED,
            ["ShipSafe guard: no commit is being pushed, so there was nothing to scan."],
        )

    blocking: dict[str, Finding] = {}
    accepted: list[tuple[Finding, BaselineIgnore]] = []
    already_remote: dict[str, Finding] = {}
    incomplete_reasons: list[str] = []
    scanned: dict[str, TreeScan] = {}
    commit_count = 0

    for update in pushing:
        remote_fingerprints: set[str] = set()
        if update.remote_commit != ZERO_COMMIT:
            try:
                base = _scan_once(repository, update.remote_commit, scanned, npm, pypi, osv)
            except GuardError as error:
                incomplete_reasons.append(str(error))
                continue
            if base.incomplete:
                incomplete_reasons.extend(base.reasons())
            remote_fingerprints = {item.fingerprint for item in base.findings}

        try:
            commits = commits_in_push(repository, update)
        except GuardError as error:
            incomplete_reasons.append(str(error))
            continue

        for commit in commits:
            commit_count += 1
            try:
                pushed = _scan_once(repository, commit, scanned, npm, pypi, osv)
            except GuardError as error:
                incomplete_reasons.append(str(error))
                continue
            if pushed.incomplete:
                incomplete_reasons.extend(pushed.reasons())

            for finding in pushed.findings:
                if finding.severity not in BLOCKING_SEVERITIES:
                    continue
                if finding.fingerprint in blocking:
                    continue
                ignore = baseline.ignores.get(finding.fingerprint)
                if ignore is not None:
                    accepted.append((finding, ignore))
                    continue
                if finding.fingerprint in remote_fingerprints:
                    already_remote[finding.fingerprint] = finding
                    continue
                blocking[finding.fingerprint] = finding

    lines = [
        f"ShipSafe guard scanned {commit_count} commit(s) being pushed "
        f"({len(pushing)} ref(s))."
    ]

    if incomplete_reasons:
        lines.append(
            "ShipSafe guard blocked this push: the scan did not finish, "
            "so nothing here may be read as a clean result."
        )
        for reason in dict.fromkeys(incomplete_reasons):
            lines.append(f"  - {reason}")
        lines.extend(_finding_lines(blocking))
        lines.append(BYPASS_NOTE)
        return GuardResult(GUARD_BLOCKED_INCOMPLETE, lines)

    if blocking:
        lines.append(
            "ShipSafe guard blocked this push: "
            f"{len(blocking)} new high or critical finding(s) in the commits being pushed."
        )
        lines.extend(_finding_lines(blocking))
        lines.append(BYPASS_NOTE)
        return GuardResult(GUARD_BLOCKED_FINDINGS, lines)

    lines.append("ShipSafe guard: no new high or critical finding in the commits being pushed.")
    for finding in already_remote.values():
        lines.append(
            f"  already on the remote, not new: {finding.rule} {finding.file}:{finding.line}"
        )
    for finding, ignore in accepted:
        lines.append(
            f"  accepted in {BASELINE_FILENAME}: {finding.rule} {finding.file}:{finding.line} "
            f"- {ignore.reason}"
        )
    return GuardResult(GUARD_ALLOWED, lines)


def _finding_lines(blocking: dict[str, Finding]) -> list[str]:
    if not blocking:
        return []
    lines = ["", "New high or critical findings:"]
    for finding in blocking.values():
        lines.extend(_format_finding(finding))
        lines.append(f"      fingerprint: {finding.fingerprint}")
    lines.extend(
        [
            "",
            "To accept a finding on purpose, record it with a written reason:",
            "  shipsafe guard ignore <fingerprint> --reason \"why this is accepted\"",
            f"The reason is stored in {BASELINE_FILENAME}; an ignore without one is refused.",
        ]
    )
    return lines


def _scan_once(
    repository: Path,
    commit: str,
    cache: dict[str, TreeScan],
    npm: NpmRegistry | None,
    pypi: PyPiRegistry | None,
    osv: OsvClient | None,
) -> TreeScan:
    """Scan a commit once per push, even when several refs share it."""
    if commit not in cache:
        cache[commit] = scan_commit(repository, commit, npm=npm, pypi=pypi, osv=osv)
    return cache[commit]


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``python -m app.guard check``."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] != ["check"]:
        sys.stderr.write("usage: python -m app.guard check\n")
        return GUARD_CANNOT_RUN
    result = check(".", sys.stdin.read())
    sys.stdout.write("\n".join(result.lines) + "\n")
    return result.exit_code


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
