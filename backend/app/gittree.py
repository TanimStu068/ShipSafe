"""Read one commit's tree straight from git's object database.

Why this exists, and why ``git archive`` is not used any more:

``git archive`` honours the repository's own ``.gitattributes``. A file marked
``export-ignore`` is left out of the archive, so a repository could hide a file
from every ShipSafe check that read commits through ``git archive`` while still
pushing it. That was found during an attacker review and is fixed here.

This module reads the tree the way git itself stores it:

1. ``git ls-tree -r -z --full-tree <commit>`` lists every blob with its mode,
   object id and path. Attributes are not consulted, so nothing in the
   repository can change what is listed.
2. ``git cat-file --batch-check`` reports each object's type and size, so a
   file above the size limit is refused before its content is read.
3. ``git cat-file --batch`` reads the content of the blobs that passed.

The same intake limits as every other ShipSafe reader apply: file count, file
size and total size. A tree that breaks a limit raises, so the caller reports an
unfinished scan rather than a clean one.

Nothing read here is executed, and the repository's own configuration is not
used: the git commands run with the system and global configuration switched
off.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .config import (
    IGNORED_DIR_NAMES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_SOURCE_BYTES,
)
from .fetch import BINARY_PROBE_BYTES, SourceFile, SourceTree

GIT_TIMEOUT_SECONDS = 60

BLOB_MODE = "100644"
EXECUTABLE_MODE = "100755"
SYMLINK_MODE = "120000"
GITLINK_MODE = "160000"


class TreeReadError(Exception):
    """The tree of a commit could not be read, with a message that can be shown."""


def git_environment() -> dict[str, str]:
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


def run_git(
    repository: Path, arguments: tuple[str, ...], stdin: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    """Run one read-only git command inside ``repository``."""
    command = ["git", *arguments]
    try:
        return subprocess.run(
            command,
            cwd=str(repository),
            env=git_environment(),
            input=stdin,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:
        raise TreeReadError("git is not installed, so the tree cannot be read.") from error
    except subprocess.TimeoutExpired as error:
        raise TreeReadError("git took too long to answer, so the tree cannot be read.") from error


def _head(repository: Path, identifier: str, limit: int) -> bytes:
    """The first ``limit`` bytes of a blob, without reading the whole object.

    An oversized blob can be gigabytes, so only enough of it is read to decide
    whether it is text.
    """
    try:
        process = subprocess.Popen(
            ["git", "cat-file", "blob", identifier],
            cwd=str(repository),
            env=git_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError as error:
        raise TreeReadError("git is not installed, so the tree cannot be read.") from error
    try:
        assert process.stdout is not None
        data = process.stdout.read(limit)
    finally:
        process.stdout.close() if process.stdout else None
        process.kill()
        process.wait(timeout=GIT_TIMEOUT_SECONDS)
    return data


def _safe_path(raw: bytes) -> str | None:
    """A normalised relative path, or None when the stored path is unsafe."""
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not name or "\x00" in name:
        return None
    if name.startswith("/") or "\\" in name:
        return None
    segments = [segment for segment in name.split("/") if segment not in {"", "."}]
    if not segments or any(segment == ".." for segment in segments):
        return None
    return "/".join(segments)


def _in_ignored_dir(relative_path: str) -> bool:
    parts = relative_path.split("/")
    return any(part in IGNORED_DIR_NAMES for part in parts[:-1])


def _decode(raw: bytes) -> str | None:
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _entries(repository: Path, commit: str) -> list[tuple[str, str, str, bytes]]:
    """``(mode, type, object id, raw path)`` for every entry in the commit's tree."""
    completed = run_git(
        repository, ("ls-tree", "-r", "-z", "--full-tree", commit)
    )
    if completed.returncode != 0:
        raise TreeReadError(
            f"the tree of commit {commit[:12]} could not be read, so it was not scanned."
        )
    entries: list[tuple[str, str, str, bytes]] = []
    for record in completed.stdout.split(b"\x00"):
        if not record:
            continue
        header, separator, path = record.partition(b"\t")
        if not separator:
            raise TreeReadError(
                f"git described the tree of commit {commit[:12]} in a way ShipSafe "
                "could not read."
            )
        parts = header.split()
        if len(parts) != 3:
            raise TreeReadError(
                f"git described the tree of commit {commit[:12]} in a way ShipSafe "
                "could not read."
            )
        mode = parts[0].decode("ascii", "replace")
        kind = parts[1].decode("ascii", "replace")
        identifier = parts[2].decode("ascii", "replace")
        if kind not in {"blob", "commit"}:
            # A submodule is the only non-blob entry a recursive listing shows.
            raise TreeReadError(
                f"the tree of commit {commit[:12]} holds an entry ShipSafe cannot read."
            )
        entries.append((mode, kind, identifier, path))
    return entries


def _sizes(repository: Path, object_ids: list[str]) -> dict[str, int]:
    """The size of each object, so an oversized file is refused before it is read."""
    if not object_ids:
        return {}
    completed = run_git(
        repository,
        ("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"),
        stdin=("\n".join(object_ids) + "\n").encode("ascii"),
    )
    if completed.returncode != 0:
        raise TreeReadError("git could not report the size of the files in this tree.")
    sizes: dict[str, int] = {}
    for line in completed.stdout.decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        identifier, kind, size = parts
        if kind != "blob" or not size.isdigit():
            raise TreeReadError("git reported an object ShipSafe cannot read as a file.")
        sizes[identifier] = int(size)
    if len(sizes) != len(object_ids):
        raise TreeReadError("git did not report the size of every file in this tree.")
    return sizes


def _contents(repository: Path, object_ids: list[str]) -> dict[str, bytes]:
    if not object_ids:
        return {}
    completed = run_git(
        repository,
        ("cat-file", "--batch"),
        stdin=("\n".join(object_ids) + "\n").encode("ascii"),
    )
    if completed.returncode != 0:
        raise TreeReadError("git could not read the files in this tree.")
    contents: dict[str, bytes] = {}
    data = completed.stdout
    position = 0
    for identifier in object_ids:
        newline = data.find(b"\n", position)
        if newline == -1:
            raise TreeReadError("git answered with a file header ShipSafe could not read.")
        header = data[position:newline].split()
        if len(header) != 3 or header[1] != b"blob" or not header[2].isdigit():
            raise TreeReadError("git answered with a file header ShipSafe could not read.")
        size = int(header[2])
        start = newline + 1
        end = start + size
        if end > len(data):
            raise TreeReadError("git answered with a file shorter than it declared.")
        contents[identifier] = data[start:end]
        position = end + 1  # the newline that ends the record
    return contents


def read_commit_tree(repository: Path, commit: str, source: str = "") -> SourceTree:
    """The text files of one commit, with the same limits as every other intake.

    A symbolic link, a submodule, an unsafe path and an oversized text file are
    counted as skipped, so a caller can never read a partly examined tree as a
    clean one. Files that are not text at all are counted separately: no
    scanner could read them, so they are reported but do not make the scan
    incomplete.
    """
    tree = SourceTree(source=source or f"commit:{commit[:12]}")
    entries = _entries(repository, commit)
    if len(entries) > MAX_FILES:
        raise TreeReadError(
            f"the tree of commit {commit[:12]} has more than {MAX_FILES} files, "
            "so it was not scanned."
        )

    wanted: list[tuple[str, str]] = []  # (path, object id)
    for mode, kind, identifier, raw_path in entries:
        relative = _safe_path(raw_path)
        if relative is None:
            tree.skipped_files += 1
            tree.skipped_paths.add(raw_path.decode("utf-8", "replace"))
            _add_note(tree, "Skipped an entry with an unsafe path.")
            continue
        if mode == SYMLINK_MODE:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            _add_note(tree, "Skipped a symbolic link.")
            continue
        if mode == GITLINK_MODE or kind == "commit":
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            _add_note(tree, "Skipped a submodule, whose content is not in this repository.")
            continue
        if mode not in {BLOB_MODE, EXECUTABLE_MODE}:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            _add_note(tree, "Skipped an entry ShipSafe cannot read as a file.")
            continue
        if _in_ignored_dir(relative):
            continue
        wanted.append((relative, identifier))

    sizes = _sizes(repository, [identifier for _, identifier in wanted])
    readable: list[tuple[str, str]] = []
    total_bytes = 0
    for relative, identifier in wanted:
        size = sizes[identifier]
        if size > MAX_FILE_BYTES:
            # A large image or archive is not text, so no scanner could read it
            # anyway. Only a large text file is a real gap in the scan.
            probe = _head(repository, identifier, BINARY_PROBE_BYTES)
            if _decode(probe) is None:
                tree.binary_files += 1
                tree.binary_paths.add(relative)
            else:
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                _add_note(tree, "Skipped a file that is too large.")
            continue
        total_bytes += size
        if total_bytes > MAX_TOTAL_SOURCE_BYTES:
            raise TreeReadError(
                f"the files in commit {commit[:12]} are larger than ShipSafe's "
                "limit, so it was not scanned."
            )
        readable.append((relative, identifier))

    contents = _contents(repository, [identifier for _, identifier in readable])
    for relative, identifier in readable:
        text = _decode(contents[identifier])
        if text is None:
            tree.binary_files += 1
            tree.binary_paths.add(relative)
            continue
        tree.files.append(SourceFile(path=relative, text=text))
    if tree.binary_files:
        _add_note(
            tree,
            f"{tree.binary_files} file(s) are not text - images, archives or "
            "compiled output - so no scanner could read them.",
        )
    return tree


def _add_note(tree: SourceTree, note: str) -> None:
    if note not in tree.notes:
        tree.notes.append(note)


def tree_bytes(tree: SourceTree) -> int:
    """The number of bytes this tree's text files occupy."""
    return sum(len(item.text.encode("utf-8", "replace")) for item in tree.files)
