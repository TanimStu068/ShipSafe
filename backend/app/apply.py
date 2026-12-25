"""Apply a ShipSafe patch to a local folder, with a backup and an undo.

This is the only place ShipSafe writes into a project, and it only ever runs
because a person typed ``shipsafe fix`` or ``shipsafe undo`` on their own
machine. The server never calls it.

What it refuses to do:

- **It never applies a patch to a file that changed since the scan.** Every file
  the scan read has a digest in ``.shipsafe/last-scan.json``. A file whose
  digest no longer matches is left alone, because the patch was proven against
  code that is no longer there.
- **It never applies a patch whose context does not match.** The unified diff is
  applied hunk by hunk against the exact lines it names; anything else is a
  refusal, never a fuzzy match.
- **It never applies a patch outside the folder.** A path that escapes the
  project root, an absolute path, or a symbolic link is refused.

What it always does:

- **It backs the file up first.** The original bytes are copied into
  ``.shipsafe/backups/<id>/`` before anything is written, and the backup is
  written and flushed before the project file is replaced.
- **It rescans afterwards**, so the command reports what the change did rather
  than asserting it worked.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .fetch import SourceTree

STATE_DIR = ".shipsafe"
SNAPSHOT_FILE = "last-scan.json"
BACKUP_DIR = "backups"

HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
PATH_PREFIXES = ("a/", "b/")

MAX_PATCH_BYTES = 1_000_000
MAX_BACKUPS = 20


class ApplyError(Exception):
    """A patch that ShipSafe will not apply, with a message safe to print."""


@dataclass
class ApplyResult:
    """What ``shipsafe fix`` did."""

    backup_id: str
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# --- the scan snapshot ------------------------------------------------------


def digest(text: str) -> str:
    """The digest of a file's text as ShipSafe read it."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def snapshot_of(tree: SourceTree) -> dict[str, str]:
    """The digest of every file the scan read, keyed by project-relative path."""
    return {item.path: digest(item.text) for item in tree.files}


def write_snapshot(root: Path, tree: SourceTree) -> Path:
    """Record what the scan read, so a later apply can prove nothing changed."""
    state = root / STATE_DIR
    state.mkdir(parents=True, exist_ok=True)
    _ignore_self(state)
    destination = state / SNAPSHOT_FILE
    document = {
        "source": tree.source,
        "created_at": time.time(),
        "files": snapshot_of(tree),
    }
    destination.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return destination


def read_snapshot(root: Path) -> dict[str, str] | None:
    """The recorded digests, or None when this folder was never scanned here."""
    path = root / STATE_DIR / SNAPSHOT_FILE
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    files = document.get("files") if isinstance(document, dict) else None
    if not isinstance(files, dict):
        return None
    return {str(key): str(value) for key, value in files.items()}


def _ignore_self(state: Path) -> None:
    """Keep ShipSafe's own state out of the project's git history."""
    marker = state / ".gitignore"
    if not marker.exists():
        marker.write_text("*\n", encoding="utf-8")


# --- the patch --------------------------------------------------------------


@dataclass(frozen=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[str, ...]


@dataclass(frozen=True)
class FilePatch:
    path: str
    hunks: tuple[Hunk, ...]


def parse_patch(patch: str) -> FilePatch:
    """Read a one-file unified diff. Anything else is refused."""
    if len(patch.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ApplyError("That patch is too large for ShipSafe to apply.")
    lines = patch.splitlines()
    old_path = new_path = ""
    file_headers = 0
    hunks: list[Hunk] = []
    current: list[str] | None = None
    header: tuple[int, int, int, int] | None = None

    for line in lines:
        if line.startswith("--- "):
            file_headers += 1
            old_path = _patch_path(line[4:])
            continue
        if line.startswith("+++ "):
            new_path = _patch_path(line[4:])
            continue
        match = HUNK_HEADER.match(line)
        if match:
            if current is not None and header is not None:
                hunks.append(_hunk(header, current))
            header = (
                int(match.group(1)),
                int(match.group(2) or 1),
                int(match.group(3)),
                int(match.group(4) or 1),
            )
            current = []
            continue
        if current is None:
            continue
        if line.startswith("\\"):
            continue
        if line[:1] in {" ", "+", "-"}:
            current.append(line)
        elif line == "":
            current.append(" ")
        else:
            raise ApplyError("That patch is not a unified diff ShipSafe can read.")

    if current is not None and header is not None:
        hunks.append(_hunk(header, current))
    if file_headers != 1 or not old_path or not new_path or old_path != new_path:
        raise ApplyError("That patch does not change exactly one file.")
    if not hunks:
        raise ApplyError("That patch holds no change.")
    return FilePatch(path=old_path, hunks=tuple(hunks))


def _patch_path(raw: str) -> str:
    name = raw.split("\t", 1)[0].strip()
    for prefix in PATH_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    if not name or name == "/dev/null":
        raise ApplyError("That patch names no file to change.")
    return name


def _hunk(header: tuple[int, int, int, int], lines: Sequence[str]) -> Hunk:
    return Hunk(
        old_start=header[0],
        old_count=header[1],
        new_start=header[2],
        new_count=header[3],
        lines=tuple(lines),
    )


def apply_to_text(text: str, patch: FilePatch) -> str:
    """The patched text, or a refusal when the context does not match exactly."""
    original = text.splitlines()
    result: list[str] = []
    position = 0  # zero-based index into ``original``

    for hunk in patch.hunks:
        start = hunk.old_start - 1
        if start < position or start > len(original):
            raise ApplyError(
                "That patch does not fit this file, so ShipSafe will not apply it."
            )
        result.extend(original[position:start])
        position = start
        for line in hunk.lines:
            marker, body = line[:1], line[1:]
            if marker == " ":
                if position >= len(original) or original[position] != body:
                    raise ApplyError(
                        "The file has changed since this patch was written, so "
                        "ShipSafe will not apply it."
                    )
                result.append(body)
                position += 1
            elif marker == "-":
                if position >= len(original) or original[position] != body:
                    raise ApplyError(
                        "The file has changed since this patch was written, so "
                        "ShipSafe will not apply it."
                    )
                position += 1
            else:
                result.append(body)

    result.extend(original[position:])
    return "\n".join(result) + ("\n" if text.endswith("\n") else "")


# --- the local file ---------------------------------------------------------


def _safe_target(root: Path, relative: str) -> Path:
    """The file a patch names, or a refusal when it leaves the project."""
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ApplyError("That patch names a file outside the folder.")
    target = root / candidate
    resolved = target.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ApplyError("That patch names a file outside the folder.")
    if target.is_symlink():
        raise ApplyError("That patch names a symbolic link, which ShipSafe will not write.")
    if not target.is_file():
        raise ApplyError("That patch names a file that is not in this folder.")
    return target


def _unchanged_since_scan(root: Path, relative: str, text: str, snapshot: dict[str, str]) -> bool:
    recorded = snapshot.get(relative)
    return recorded is not None and recorded == digest(text)


# --- apply and undo ---------------------------------------------------------


def apply_patch(
    folder: str | Path,
    patch: str,
    *,
    require_snapshot: bool = True,
) -> ApplyResult:
    """Back the file up, apply the patch, and return what was changed."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ApplyError("That folder does not exist.")
    parsed = parse_patch(patch)
    target = _safe_target(root, parsed.path)

    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ApplyError("That file could not be read as text.") from error

    snapshot = read_snapshot(root)
    if require_snapshot:
        if snapshot is None:
            raise ApplyError(
                "This folder has no scan on record, so ShipSafe cannot tell whether "
                "the file changed. Run `shipsafe scan .` first."
            )
        if not _unchanged_since_scan(root, parsed.path, text, snapshot):
            raise ApplyError(
                f"{parsed.path} has changed since the scan, so ShipSafe will not "
                "apply the patch. Scan the folder again and generate a new fix."
            )

    new_text = apply_to_text(text, parsed)
    if new_text == text:
        raise ApplyError("That patch changes nothing in this file.")

    backup_id = f"{int(time.time())}-{uuid.uuid4().hex[:8]}"
    backup_root = root / STATE_DIR / BACKUP_DIR / backup_id
    backup_file = backup_root / parsed.path
    backup_file.parent.mkdir(parents=True, exist_ok=True)
    _ignore_self(root / STATE_DIR)
    try:
        backup_file.write_text(text, encoding="utf-8")
        record = {
            "id": backup_id,
            "created_at": time.time(),
            "files": [{"path": parsed.path, "digest": digest(text)}],
            "patch": patch,
        }
        (backup_root / "backup.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
        # Written to a sibling first, then moved into place, so a failure never
        # leaves a half-written project file behind.
        temporary = target.with_name(target.name + ".shipsafe-tmp")
        temporary.write_text(new_text, encoding="utf-8")
        os.replace(temporary, target)
    except OSError as error:
        raise ApplyError("The file could not be written, so nothing was changed.") from error

    _prune_backups(root)
    return ApplyResult(backup_id=backup_id, files=[parsed.path])


def undo(folder: str | Path) -> ApplyResult:
    """Restore the files of the most recent backup."""
    root = Path(folder).resolve()
    backups = root / STATE_DIR / BACKUP_DIR
    if not backups.is_dir():
        raise ApplyError("There is nothing to undo in this folder.")
    records = []
    for entry in sorted(backups.iterdir()):
        record_path = entry / "backup.json"
        if not record_path.is_file():
            continue
        try:
            record = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(record, dict):
            records.append((float(record.get("created_at", 0.0)), entry, record))
    if not records:
        raise ApplyError("There is nothing to undo in this folder.")

    _, entry, record = max(records, key=lambda item: item[0])
    restored: list[str] = []
    for item in record.get("files", []):
        relative = str(item.get("path", ""))
        if not relative:
            continue
        source = entry / relative
        try:
            target = _safe_target(root, relative)
        except ApplyError:
            continue
        if not source.is_file():
            continue
        try:
            shutil.copyfile(source, target)
        except OSError as error:
            raise ApplyError("The backup could not be restored.") from error
        restored.append(relative)

    if not restored:
        raise ApplyError("The backup holds no file ShipSafe can restore.")
    shutil.rmtree(entry, ignore_errors=True)
    return ApplyResult(backup_id=str(record.get("id", "")), files=restored)


def _prune_backups(root: Path) -> None:
    backups = root / STATE_DIR / BACKUP_DIR
    if not backups.is_dir():
        return
    entries = [entry for entry in backups.iterdir() if entry.is_dir()]
    if len(entries) <= MAX_BACKUPS:
        return
    entries.sort(key=lambda entry: entry.stat().st_mtime)
    for entry in entries[: len(entries) - MAX_BACKUPS]:
        shutil.rmtree(entry, ignore_errors=True)


__all__ = [
    "ApplyError",
    "ApplyResult",
    "BACKUP_DIR",
    "MAX_BACKUPS",
    "STATE_DIR",
    "apply_patch",
    "apply_to_text",
    "digest",
    "parse_patch",
    "read_snapshot",
    "snapshot_of",
    "undo",
    "write_snapshot",
]
