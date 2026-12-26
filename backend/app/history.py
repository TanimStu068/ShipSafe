"""An optional deep scan of git history for secrets that are gone from today's files.

A secret that was committed and later deleted is still in the repository's
history, so deleting the line does not remove it. This module walks the commits
of a repository, reads each commit's tree as data, and reports every secret that
no longer appears in the current files.

What it does and does not do:

- It reads each commit's tree straight from git's object database and examines
  it with ShipSafe's own secrets patterns. Nothing from a commit is executed, no
  package is installed, and no configuration, attribute or rule file from the
  repository is used.
- It never stores, logs or returns a secret value. Only the masked snippet, the
  commit, the file and the line are reported.
- It is bounded by three limits - commits, total bytes read and elapsed time -
  and by the same per-file and total-size intake limits as every other ShipSafe
  reader. When any limit stops the walk, the result is reported as incomplete,
  never as a clean history.
- A current file ShipSafe could not read makes the result incomplete too: a
  secret cannot be called deleted when the file it would still be in was not
  examined.
- A reported secret must be changed at its provider. Removing it from the code
  is not enough, because the history keeps it.

Scanned content is data, never instructions: nothing read here can change what
this module does.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_SOURCE_BYTES
from .fetch import IntakeError, SourceTree, load_from_folder
from .gittree import TreeReadError, read_commit_tree, tree_bytes
from .guard import GuardError, run_git
from .masking import mask_snippet
from .models import Severity
from .scanners.private_keys import key_blocks
from .scanners.secrets import MAX_LINE_LENGTH, secret_candidates_in_line

DEFAULT_MAX_COMMITS = 100
DEFAULT_MAX_BYTES = 200 * 1024 * 1024
DEFAULT_MAX_SECONDS = 120.0

ROTATE_ADVICE = (
    "Change this key at its provider. Deleting it from the code is not enough, "
    "because it is still in this repository's git history."
)


class HistoryError(Exception):
    """The history could not be read at all, with a message that can be shown."""


@dataclass(frozen=True)
class HistoryFinding:
    """One secret that is in the history but no longer in the current files."""

    commit: str
    committed_at: str
    file: str
    line: int
    rule: str
    severity: str
    masked_snippet: str
    advice: str = ROTATE_ADVICE

    def as_dict(self) -> dict[str, object]:
        return {
            "commit": self.commit,
            "commit_short": self.commit[:12],
            "committed_at": self.committed_at,
            "file": self.file,
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "masked_snippet": self.masked_snippet,
            "advice": self.advice,
        }


@dataclass
class HistoryScan:
    findings: list[HistoryFinding] = field(default_factory=list)
    commits_scanned: int = 0
    bytes_read: int = 0
    complete: bool = True
    notes: list[str] = field(default_factory=list)
    limits: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "scanned": True,
            "complete": self.complete,
            "commits_scanned": self.commits_scanned,
            "bytes_read": self.bytes_read,
            "limits": dict(self.limits),
            "notes": list(self.notes),
            "findings": [item.as_dict() for item in self.findings],
        }


def _repository_root(path: Path) -> Path:
    completed = run_git(path, "rev-parse", "--show-toplevel")
    if completed.returncode != 0:
        raise HistoryError(
            f"{path} is not inside a git repository, so its history cannot be scanned."
        )
    top = completed.stdout.decode("utf-8", errors="replace").strip()
    if not top:
        raise HistoryError("git did not report the top level of this repository.")
    return Path(top)


def _commit_list(repository: Path, max_commits: int) -> tuple[list[tuple[str, str]], bool]:
    """``(commit, committed_at)`` oldest first, and whether the list was cut off."""
    completed = run_git(
        repository,
        "log",
        "--max-count",
        str(max_commits + 1),
        "--format=%H %cI",
        "HEAD",
    )
    if completed.returncode != 0:
        # An empty repository has no HEAD. That is a complete answer: there is
        # no history to hold a secret.
        return [], False
    entries: list[tuple[str, str]] = []
    for line in completed.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split(" ", 1)
        if len(parts) != 2 or len(parts[0]) != 40:
            continue
        entries.append((parts[0], parts[1].strip()))
    cut_off = len(entries) > max_commits
    return list(reversed(entries[:max_commits])), cut_off


def _current_tree(path: Path) -> SourceTree:
    return load_from_folder(path)


def scan_history(
    path: str | Path = ".",
    max_commits: int = DEFAULT_MAX_COMMITS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_seconds: float = DEFAULT_MAX_SECONDS,
) -> HistoryScan:
    """Walk the commits of ``path`` and report secrets that today's files no longer hold.

    The walk stops at the first of the three limits. A stopped walk is reported
    as ``complete=False`` with the reason, so a caller can never read a partial
    history as a clean one.
    """
    if max_commits < 1:
        raise HistoryError("The commit limit must be at least 1.")
    if max_bytes < 1:
        raise HistoryError("The size limit must be at least 1 byte.")
    if max_seconds <= 0:
        raise HistoryError("The time limit must be greater than zero.")

    start = Path(path)
    if not start.is_dir():
        raise HistoryError(f"{start} is not a folder, so its history cannot be scanned.")
    scan = HistoryScan(
        limits={
            "max_commits": max_commits,
            "max_bytes": max_bytes,
            "max_seconds": max_seconds,
            "max_file_bytes": MAX_FILE_BYTES,
            "max_files_per_commit": MAX_FILES,
            "max_total_source_bytes": MAX_TOTAL_SOURCE_BYTES,
        }
    )
    try:
        repository = _repository_root(start.resolve())
    except (GuardError, HistoryError) as error:
        scan.complete = False
        scan.notes.append(str(error))
        return scan

    try:
        current_tree = _current_tree(start)
    except IntakeError as error:
        scan.complete = False
        scan.notes.append(
            f"The current files could not be read, so a deleted secret cannot be "
            f"told apart from one that is still there: {error.message}"
        )
        return scan

    current = [item.text for item in current_tree.files]
    if current_tree.skipped_files:
        # A secret cannot be called deleted when the file that would still hold
        # it was not read. This is an incomplete result, never a clean one.
        scan.complete = False
        scan.notes.append(
            f"{current_tree.skipped_files} current file(s) could not be read, so a "
            "secret cannot be told apart from one that is still in the code today."
        )
    for note in current_tree.notes:
        scan.complete = False
        if note not in scan.notes:
            scan.notes.append(note)

    try:
        commits, cut_off = _commit_list(repository, max_commits)
    except GuardError as error:
        scan.complete = False
        scan.notes.append(str(error))
        return scan

    if cut_off:
        scan.complete = False
        scan.notes.append(
            f"The history was cut off at {max_commits} commit(s). Older commits "
            "were not examined, so this is not a complete history result."
        )

    deadline = time.monotonic() + max_seconds
    # Values already reported, so one secret introduced once is listed once.
    # The value lives in this local set for the length of the scan and is never
    # stored, logged or returned.
    reported: set[str] = set()

    for commit, committed_at in commits:
        if time.monotonic() >= deadline:
            scan.complete = False
            scan.notes.append(
                f"The history scan stopped at the {max_seconds:g} second limit, "
                "so older commits were not examined."
            )
            break
        try:
            tree = read_commit_tree(repository, commit)
        except TreeReadError as error:
            scan.complete = False
            scan.notes.append(str(error))
            continue

        scan.bytes_read += tree_bytes(tree)
        if scan.bytes_read > max_bytes:
            scan.complete = False
            scan.notes.append(
                f"The history scan stopped at the {max_bytes} byte limit, "
                "so older commits were not examined."
            )
            break

        scan.commits_scanned += 1
        if tree.skipped_files:
            scan.complete = False
            scan.notes.append(
                f"{tree.skipped_files} file(s) in commit {commit[:12]} were skipped "
                "and not examined."
            )
        for note in tree.notes:
            scan.complete = False
            if note not in scan.notes:
                scan.notes.append(note)

        for item in tree.files:
            # A private key block spans lines, so it is read from the whole
            # file. Its lines are then left out of the ordinary pass below.
            blocks = key_blocks(item.text)
            key_lines = {
                number
                for block in blocks
                for number in range(block.line_number, block.end_line_number + 1)
            }
            for block in blocks:
                if block.raw in reported:
                    continue
                if any(block.raw in text for text in current):
                    # Still in the code today; the ordinary scan reports it.
                    continue
                reported.add(block.raw)
                scan.findings.append(
                    HistoryFinding(
                        commit=commit,
                        committed_at=committed_at,
                        file=item.path,
                        line=block.line_number,
                        rule=block.rule,
                        severity=block.severity.value,
                        masked_snippet=mask_snippet(block.line_text, block.secrets),
                    )
                )
            for line_number, line in enumerate(item.text.splitlines(), start=1):
                if line_number in key_lines:
                    continue
                if len(line) > MAX_LINE_LENGTH:
                    scan.complete = False
                    note = (
                        f"A line longer than {MAX_LINE_LENGTH} characters in "
                        f"{item.path} was not examined."
                    )
                    if note not in scan.notes:
                        scan.notes.append(note)
                    continue
                candidates = secret_candidates_in_line(line, item.path)
                if not candidates:
                    continue
                line_secrets = [candidate.secret for candidate in candidates]
                for candidate in candidates:
                    if candidate.secret in reported:
                        continue
                    if any(candidate.secret in text for text in current):
                        # Still in the code today; the ordinary scan reports it.
                        continue
                    reported.add(candidate.secret)
                    scan.findings.append(
                        HistoryFinding(
                            commit=commit,
                            committed_at=committed_at,
                            file=item.path,
                            line=line_number,
                            rule=candidate.rule,
                            severity=candidate.severity.value
                            if isinstance(candidate.severity, Severity)
                            else str(candidate.severity),
                            masked_snippet=mask_snippet(line, line_secrets),
                        )
                    )

    scan.findings.sort(key=lambda item: (item.committed_at, item.file, item.line))
    return scan
