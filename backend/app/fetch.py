"""Safe code intake: a GitHub clone or an uploaded ZIP becomes a list of text files.

Rules from blueprint section 8:
- Never run scanned code and never install its packages.
- Accept only ``https://github.com`` URLs, or a ZIP.
- Block path tricks and symlinks.
- Limit size, file count and time.
- Do not use configuration or rule files from the scanned project.

The ZIP is read in memory and never written to disk. The clone goes to a
temporary directory that is removed before this function returns. The tree
that was read is returned to the caller, which holds it in memory for a
bounded time so a fix can be offered and rescanned.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .config import (
    CLONE_TIMEOUT_SECONDS,
    IGNORED_DIR_NAMES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_SOURCE_BYTES,
    MAX_UPLOAD_BYTES,
)

OWNER_OR_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
ALLOWED_HOSTS = frozenset({"github.com", "www.github.com"})
ZIP_MAGIC = b"PK\x03\x04"


class IntakeError(Exception):
    """A request that ShipSafe refuses, with a safe message for the client."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


def remove_tree(path: str | Path) -> bool:
    """Delete a directory tree, including read-only entries.

    A scanned repository can contain directories with no write permission.
    ``shutil.rmtree(..., ignore_errors=True)`` then leaves that subtree on
    disk, so scanned code would outlive the scan. The offending directory is
    made writable and the removal is retried.

    Returns True when nothing is left behind.
    """
    target = Path(path)

    def make_writable(function, failed_path, _excinfo):
        try:
            os.chmod(failed_path, stat.S_IRWXU)
            parent = os.path.dirname(failed_path)
            if parent:
                os.chmod(parent, stat.S_IRWXU)
            function(failed_path)
        except OSError:
            pass

    shutil.rmtree(target, onexc=make_writable)
    return not target.exists()


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str


@dataclass
class SourceTree:
    source: str
    files: list[SourceFile] = field(default_factory=list)
    skipped_files: int = 0
    notes: list[str] = field(default_factory=list)
    # The names of the entries that were refused. A comparison needs the names,
    # not just the count: a finding in a file that was skipped must not be
    # reported as fixed.
    skipped_paths: set[str] = field(default_factory=set)


def parse_github_url(url: str) -> str:
    """Return ``owner/repo`` for an accepted URL, or raise ``IntakeError``.

    Anything that is not ``https://github.com/<owner>/<repo>`` is refused:
    other hosts, other schemes, credentials, ports, query strings, fragments
    and deeper paths such as ``/tree/main``.
    """
    candidate = url.strip()
    if len(candidate) > 300:
        raise IntakeError("bad_url", "That URL is too long.")
    parts = urlsplit(candidate)
    if parts.scheme.lower() != "https":
        raise IntakeError("bad_scheme", "Only https://github.com URLs are accepted.")
    if parts.username or parts.password:
        raise IntakeError("bad_url", "URLs with credentials are not accepted.")
    if parts.port is not None:
        raise IntakeError("bad_url", "URLs with a port are not accepted.")
    if parts.query or parts.fragment:
        raise IntakeError("bad_url", "URLs with a query or fragment are not accepted.")
    if (parts.hostname or "").lower() not in ALLOWED_HOSTS:
        raise IntakeError("bad_host", "Only https://github.com URLs are accepted.")

    segments = [segment for segment in parts.path.split("/") if segment]
    if len(segments) != 2:
        raise IntakeError(
            "bad_path", "Use the repository URL, for example https://github.com/owner/repo."
        )
    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not _is_safe_segment(owner) or not _is_safe_segment(repo):
        raise IntakeError("bad_path", "That repository path is not valid.")
    return f"{owner}/{repo}"


def _is_safe_segment(segment: str) -> bool:
    if segment in {"", ".", ".."} or segment.startswith("-"):
        return False
    return OWNER_OR_REPO.match(segment) is not None


def load_from_github(url: str) -> SourceTree:
    """Shallow-clone a public GitHub repository and read its text files."""
    slug = parse_github_url(url)
    clone_url = f"https://github.com/{slug}.git"
    workdir = tempfile.mkdtemp(prefix="shipsafe-clone-")
    try:
        _clone(clone_url, Path(workdir) / "repo")
        tree = _read_directory(Path(workdir) / "repo", source=f"github:{slug}")
        return tree
    finally:
        remove_tree(workdir)


def _clone(clone_url: str, destination: Path) -> None:
    """Run git with a hardened environment.

    The URL is rebuilt from validated parts, so nothing the client typed
    reaches the command line. Only the https protocol is allowed, hooks are
    disabled, submodules are not fetched and the clone is shallow.
    """
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(destination.parent),
        "LANG": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/true",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "https",
    }
    command = [
        "git",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "http.followRedirects=false",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        clone_url,
        str(destination),
    ]
    try:
        completed = subprocess.run(
            command,
            env=env,
            cwd=str(destination.parent),
            capture_output=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise IntakeError(
            "clone_timeout", "Cloning the repository took too long."
        ) from error
    except FileNotFoundError as error:
        raise IntakeError("git_missing", "git is not installed on the server.") from error
    if completed.returncode != 0:
        # git's stderr can quote remote content, so it is not shown to the client.
        raise IntakeError(
            "clone_failed",
            "Could not clone that repository. Check that it exists and is public.",
        )


def load_from_folder(path: str | Path) -> SourceTree:
    """Read a folder on this machine, with the same limits as a clone.

    The walk never follows a symbolic link, never opens an ignored folder and
    never reads a file above the size limit, so a folder scan cannot reach
    outside the folder it was given. Nothing in the folder is executed.
    """
    root = Path(path)
    if not root.exists():
        raise IntakeError("not_found", "That folder does not exist.")
    if not root.is_dir():
        raise IntakeError("not_a_folder", "That path is not a folder.")
    return _read_directory(root.resolve(), source=f"folder:{root}")


def load_from_zip(data: bytes) -> SourceTree:
    """Read an uploaded ZIP in memory without extracting it."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise IntakeError("too_large", "That upload is larger than the limit.")
    if not data.startswith(ZIP_MAGIC):
        raise IntakeError("not_a_zip", "That upload is not a ZIP file.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as error:
        raise IntakeError("not_a_zip", "That upload is not a readable ZIP file.") from error

    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_FILES:
            raise IntakeError("too_many_files", "That ZIP has too many files.")
        declared_total = sum(info.file_size for info in infos)
        if declared_total > MAX_TOTAL_SOURCE_BYTES:
            raise IntakeError("too_large", "The files in that ZIP are too large.")

        tree = SourceTree(source="zip")
        total_bytes = 0
        for info in infos:
            relative = _safe_zip_name(info.filename)
            if relative is None:
                tree.skipped_files += 1
                tree.skipped_paths.add(info.filename)
                _add_note(tree, "Skipped an entry with an unsafe path.")
                continue
            if _is_symlink_entry(info):
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                _add_note(tree, "Skipped a symbolic link.")
                continue
            if info.flag_bits & 0x1:
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                _add_note(tree, "Skipped an encrypted entry.")
                continue
            if _in_ignored_dir(relative):
                continue
            try:
                with archive.open(info) as handle:
                    raw = handle.read(MAX_FILE_BYTES + 1)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                _add_note(tree, "Skipped an entry that could not be read.")
                continue
            if len(raw) > MAX_FILE_BYTES:
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                _add_note(tree, "Skipped a file that is too large.")
                continue
            total_bytes += len(raw)
            if total_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise IntakeError("too_large", "The files in that ZIP are too large.")
            text = _decode(raw)
            if text is None:
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                continue
            tree.files.append(SourceFile(path=relative, text=text))
        return tree


def _safe_zip_name(name: str) -> str | None:
    """Return a normalised relative path, or None when the entry is unsafe."""
    if not name or "\x00" in name:
        return None
    if name.startswith("/") or name.startswith("\\") or ":" in name:
        return None
    if "\\" in name:
        return None
    segments = [segment for segment in name.split("/") if segment not in {"", "."}]
    if not segments or any(segment == ".." for segment in segments):
        return None
    return "/".join(segments)


def _is_symlink_entry(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode) != 0


def _in_ignored_dir(relative_path: str) -> bool:
    parts = relative_path.split("/")
    return any(part in IGNORED_DIR_NAMES for part in parts[:-1])


def _read_directory(root: Path, source: str) -> SourceTree:
    """Walk a cloned directory, skipping links, ignored folders and big files."""
    tree = SourceTree(source=source)
    total_bytes = 0
    for path in _walk(root, tree):
        relative = path.relative_to(root).as_posix()
        if _in_ignored_dir(relative):
            continue
        if len(tree.files) >= MAX_FILES:
            raise IntakeError("too_many_files", "That repository has too many files.")
        try:
            size = path.stat().st_size
        except OSError:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            continue
        if size > MAX_FILE_BYTES:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            _add_note(tree, "Skipped a file that is too large.")
            continue
        total_bytes += size
        if total_bytes > MAX_TOTAL_SOURCE_BYTES:
            raise IntakeError("too_large", "The files in that repository are too large.")
        try:
            raw = path.read_bytes()
        except OSError:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            continue
        text = _decode(raw)
        if text is None:
            tree.skipped_files += 1
            tree.skipped_paths.add(relative)
            continue
        tree.files.append(SourceFile(path=relative, text=text))
    return tree


def _walk(root: Path, tree: SourceTree) -> Iterator[Path]:
    """Yield regular files under ``root``; symlinks are never followed.

    A symlink is counted as skipped, because it may point at content the scan
    cannot see, and a scan that skipped a file must not look clean.
    """
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                # A link can point outside the clone, so it is never opened.
                tree.skipped_files += 1
                try:
                    tree.skipped_paths.add(entry.relative_to(root).as_posix())
                except ValueError:  # pragma: no cover - entry is under root
                    pass
                _add_note(tree, "Skipped a symbolic link.")
                continue
            if entry.is_dir():
                if entry.name in IGNORED_DIR_NAMES:
                    continue
                stack.append(entry)
            elif entry.is_file():
                yield entry


def _decode(raw: bytes) -> str | None:
    """Decode a file as text, or return None for binary content."""
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _add_note(tree: SourceTree, note: str) -> None:
    """Record a skip reason once, so the report stays readable."""
    if note not in tree.notes:
        tree.notes.append(note)
