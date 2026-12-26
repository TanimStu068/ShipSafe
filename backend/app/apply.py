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
import stat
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
    if state.is_symlink() or not state.resolve().is_relative_to(root.resolve()):
        # Nothing is recorded through a link: `shipsafe fix` then refuses to
        # change files here, which is the safe answer.
        raise OSError("ShipSafe's state folder is a link or lies outside the folder.")
    destination = state / SNAPSHOT_FILE
    if destination.is_symlink():
        raise OSError("ShipSafe's scan record is a symbolic link.")
    try:
        state.mkdir(parents=True, exist_ok=True)
        _ignore_self(state)
    except ApplyError as error:
        raise OSError(str(error)) from error
    document = {
        "source": tree.source,
        "created_at": time.time(),
        "files": snapshot_of(tree),
    }
    destination.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return destination


def read_snapshot(root: Path) -> dict[str, str] | None:
    """The recorded digests, or None when this folder was never scanned here."""
    state = root / STATE_DIR
    if state.is_symlink():
        return None
    path = state / SNAPSHOT_FILE
    if path.is_symlink():
        return None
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
    if marker.is_symlink():
        raise ApplyError(
            "ShipSafe's own state folder holds a symbolic link, so ShipSafe "
            "will not write there."
        )
    if not marker.exists():
        _write_new_file(marker, "*\n")


def _refuse_links(root: Path, path: Path) -> None:
    """Refuse when a symbolic link inside the folder is in the way.

    A link can point anywhere, so writing through one would write outside the
    folder the reader asked ShipSafe to work in.
    """
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ApplyError(
                "A symbolic link inside this folder is in the way, and ShipSafe "
                "will not write through it."
            )


def _write_new_file(path: Path, text: str, mode: int = 0o600) -> None:
    """Create ``path`` with ``text`` and fail when anything is already there.

    ``O_EXCL`` (and ``O_NOFOLLOW`` where the platform has it) means a link
    planted at this name is never written through.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _safe_state(root: Path) -> Path:
    """ShipSafe's own state folder, or a refusal when it is a link or leaves the folder."""
    state = root / STATE_DIR
    if state.is_symlink():
        raise ApplyError(
            "ShipSafe's own state folder in this project is a symbolic link, "
            "which ShipSafe will not write through."
        )
    if not state.resolve().is_relative_to(root.resolve()):
        raise ApplyError(
            "ShipSafe's own state folder is outside this project, so ShipSafe "
            "will not write there."
        )
    return state


def _holds_a_link(base: Path, path: Path) -> bool:
    """True when any part of ``path`` below ``base`` is a symbolic link."""
    current = base
    for part in path.relative_to(base).parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _temporary_path(target: Path) -> Path:
    """A fresh, unguessable name beside ``target`` for the replacement file.

    The name is random, and it is created with ``O_EXCL``, so nothing that
    already sits in the folder can be written through.
    """
    return target.with_name(f".{target.name}.{uuid.uuid4().hex}.shipsafe-tmp")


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


def apply_patches_to_text(text: str, patches: Sequence[FilePatch]) -> str:
    """The text with every patch applied to it, or a refusal when two overlap.

    Each patch was proven against the same unchanged file, so none of them can
    be applied to the result of another: their line numbers all count into the
    original text. Every patch is therefore checked against that original on
    its own, and then the changes they make are put together in one pass over
    it, in file order.

    The surrounding context of two patches may overlap without either of them
    changing the other's lines, so only the lines a patch really changes are
    compared. Two fixes that change the same lines cannot both be true of one
    file, so that is a refusal rather than a silent choice between them.
    """
    if not patches:
        return text
    for patch in patches:
        # Refuses a patch whose context is not the text it was written for.
        apply_to_text(text, patch)

    edits = sorted(
        (_net_edit(hunk) for patch in patches for hunk in patch.hunks),
        key=lambda edit: edit[0],
    )
    position = 0
    result: list[str] = []
    for start, removed, added in edits:
        if start < position:
            raise ApplyError(
                "Two fixes for this file change the same lines, so ShipSafe "
                "cannot put them in one copy of it."
            )
        result.extend(text.splitlines()[position:start])
        result.extend(added)
        position = start + removed
    original = text.splitlines()
    result.extend(original[position:])
    return "\n".join(result) + ("\n" if text.endswith("\n") else "")


def _net_edit(hunk: Hunk) -> tuple[int, int, list[str]]:
    """What one hunk changes, as ``(first line, lines removed, lines added)``.

    Lines are counted from zero into the original text. The context lines
    around the change are dropped, so two hunks whose context overlaps can
    still be put together as long as neither changes the other's lines.
    """
    first = 0
    while first < len(hunk.lines) and hunk.lines[first][:1] == " ":
        first += 1
    last = len(hunk.lines)
    while last > first and hunk.lines[last - 1][:1] == " ":
        last -= 1
    changed = hunk.lines[first:last]
    removed = 0
    added: list[str] = []
    for line in changed:
        marker, body = line[:1], line[1:]
        if marker == "+":
            added.append(body)
        else:
            # A context line between two changes of one hunk is part of the
            # region this edit replaces, so it has to be carried over or the
            # lines between the changes would be dropped from the result.
            removed += 1
            if marker == " ":
                added.append(body)
    return hunk.old_start - 1 + first, removed, added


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


def _replace_file(target: Path, new_text: str, mode: int) -> None:
    """Write ``new_text`` over ``target`` through a fresh file in the same folder.

    The replacement is a new file with an unguessable name, created with
    ``O_EXCL`` (and ``O_NOFOLLOW`` where the platform has it), so a link planted
    beside the target can never receive the text. The target's own mode is
    kept, because the replacement is moved into place rather than written in.
    """
    temporary = _temporary_path(target)
    try:
        _write_new_file(temporary, new_text)
        os.chmod(temporary, mode)
        if target.is_symlink():
            raise ApplyError(
                "That file became a symbolic link, so ShipSafe will not write it."
            )
        os.replace(temporary, target)
    except FileExistsError as error:
        raise ApplyError(
            f"A file named {temporary.name} is already in the way, so ShipSafe "
            "will not write there."
        ) from error
    except BaseException:
        try:
            if not temporary.is_symlink():
                temporary.unlink()
        except OSError:
            pass
        raise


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
    _refuse_links(root, target)
    state = _safe_state(root)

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
    backup_root = state / BACKUP_DIR / backup_id
    backup_file = backup_root / parsed.path
    record_path = backup_root / "backup.json"
    mode = stat.S_IMODE(target.stat().st_mode)
    try:
        if _holds_a_link(state, backup_root) or _holds_a_link(state, backup_file):
            raise ApplyError(
                "ShipSafe's own state folder holds a symbolic link, so ShipSafe "
                "will not write there."
            )
        state.mkdir(parents=True, exist_ok=True)
        _ignore_self(state)
        backup_file.parent.mkdir(parents=True, exist_ok=True)
        _write_new_file(backup_file, text)
        record = {
            "id": backup_id,
            "created_at": time.time(),
            "files": [{"path": parsed.path, "digest": digest(text)}],
            "patch": patch,
        }
        _write_new_file(record_path, json.dumps(record, indent=2) + "\n")
        # Written to a fresh sibling first, then moved into place, so a failure
        # never leaves a half-written project file behind.
        _replace_file(target, new_text, mode)
    except ApplyError:
        # Nothing was changed, so the backup this call made would only be a
        # second copy of the file that is still there.
        if not _holds_a_link(state, backup_root):
            shutil.rmtree(backup_root, ignore_errors=True)
        raise
    except OSError as error:
        shutil.rmtree(backup_root, ignore_errors=True)
        raise ApplyError("The file could not be written, so nothing was changed.") from error

    _prune_backups(state)
    return ApplyResult(backup_id=backup_id, files=[parsed.path])


def undo(folder: str | Path) -> ApplyResult:
    """Restore the files of the most recent backup."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ApplyError("That folder does not exist.")
    state = _safe_state(root)
    backups = state / BACKUP_DIR
    if backups.is_symlink() or not backups.is_dir():
        raise ApplyError("There is nothing to undo in this folder.")
    records = []
    for entry in sorted(backups.iterdir()):
        if entry.is_symlink():
            continue
        record_path = entry / "backup.json"
        if record_path.is_symlink() or not record_path.is_file():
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
        if _holds_a_link(entry, source):
            raise ApplyError("The backup holds a symbolic link, so nothing was restored.")
        try:
            target = _safe_target(root, relative)
            _refuse_links(root, target)
        except ApplyError:
            raise ApplyError(
                "A file this backup would restore is missing or is a symbolic "
                "link, so nothing was restored and the backup was kept."
            )
        if not source.is_file():
            raise ApplyError("The backup is incomplete, so nothing was restored.")
        try:
            text = source.read_text(encoding="utf-8")
            _replace_file(target, text, stat.S_IMODE(target.stat().st_mode))
        except (OSError, UnicodeDecodeError, ApplyError) as error:
            raise ApplyError("The backup could not be restored.") from error
        restored.append(relative)

    if not restored:
        raise ApplyError("The backup holds no file ShipSafe can restore.")
    shutil.rmtree(entry, ignore_errors=True)
    return ApplyResult(backup_id=str(record.get("id", "")), files=restored)


def _prune_backups(state: Path) -> None:
    backups = state / BACKUP_DIR
    if not backups.is_dir():
        return
    # A link is never followed and never removed here: only ShipSafe's own
    # backup folders, which are plain directories, are pruned.
    entries = [
        entry
        for entry in backups.iterdir()
        if entry.is_dir() and not entry.is_symlink()
    ]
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
    "apply_patches_to_text",
    "apply_to_text",
    "digest",
    "parse_patch",
    "read_snapshot",
    "snapshot_of",
    "undo",
    "write_snapshot",
]
