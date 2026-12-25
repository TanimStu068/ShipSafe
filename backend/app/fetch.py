"""Safe code intake: a GitHub clone, a GitHub ZIP or an uploaded ZIP becomes a
list of text files.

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

Two kinds of "not read" are kept apart, because they mean different things:

- **skipped** - an entry ShipSafe should have read and could not: a file above
  the size limit that is text, a symbolic link, an unsafe path, an encrypted
  entry, an unreadable entry. A scan with any of these is incomplete.
- **not text** - an image, an archive, compiled output. No ShipSafe scanner
  reads binary content, so these are reported but never make a scan
  incomplete. Counting them made almost every real repository "Scan
  incomplete" and hid the cases that really were unfinished.
"""

from __future__ import annotations

import http.client
import io
import os
import re
import shutil
import signal
import ssl
import stat
import subprocess
import tempfile
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .config import (
    IGNORED_DIR_NAMES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_SOURCE_BYTES,
    MAX_UPLOAD_BYTES,
    PROBE_TIMEOUT_SECONDS,
    ZIP_DOWNLOAD_HOSTS,
    ZIP_DOWNLOAD_MAX_BYTES,
    clone_timeout_seconds,
)

OWNER_OR_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
ALLOWED_HOSTS = frozenset({"github.com", "www.github.com"})
ZIP_MAGIC = b"PK\x03\x04"

# How much of a file is read to decide whether it is text. A NUL byte in the
# first few kilobytes is the same test git and diff use.
BINARY_PROBE_BYTES = 8000

# The stages intake reports, so the Progress screen can show real steps.
STAGE_CONNECT = "connect"
STAGE_FETCH = "fetch"
STAGE_READ = "read"

# How the code was fetched, so the fetch stage can be worded correctly.
FETCH_CLONE = "clone"
FETCH_ZIP = "zip"

StageCallback = Callable[[str, str, str], None]

NOT_FOUND_MESSAGE = (
    "That repository does not exist or is not public. Check the URL, or upload a ZIP instead."
)
NETWORK_MESSAGE = (
    "ShipSafe could not reach GitHub. Check the connection and try again, "
    "or upload a ZIP instead."
)
TIMEOUT_MESSAGE = "Cloning the repository took too long."

# git's own wording, matched only to choose ShipSafe's message. None of it is
# ever shown to a client.
_NOT_FOUND_MARKERS = (
    "repository not found",
    "could not read username",
    "could not read password",
    "authentication failed",
    "terminal prompts disabled",
    "no such repository",
)
_NETWORK_MARKERS = (
    "could not resolve host",
    "connection refused",
    "connection reset",
    "failed to connect",
    "network is unreachable",
    "temporary failure in name resolution",
    "timed out",
    "timeout",
    "transfer closed",
    "operation timed out",
    "ssl",
    "proxy",
)


class IntakeError(Exception):
    """A request that ShipSafe refuses, with a safe message for the client."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


class _CommandTimeout(Exception):
    """A git command ran past its limit and was killed."""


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
    # Entries ShipSafe should have read and could not. Any of these makes the
    # scan incomplete.
    skipped_files: int = 0
    notes: list[str] = field(default_factory=list)
    # The names of the entries that were refused. A comparison needs the names,
    # not just the count: a finding in a file that was skipped must not be
    # reported as fixed.
    skipped_paths: set[str] = field(default_factory=set)
    # Entries that are not text at all, so no scanner could read them. Reported
    # for honesty, but they do not make the scan incomplete.
    binary_files: int = 0
    binary_paths: set[str] = field(default_factory=set)


def _announce(on_stage: StageCallback | None, key: str, state: str, detail: str = "") -> None:
    """Report a stage. Progress must never be able to break an intake."""
    if on_stage is None:
        return
    try:
        on_stage(key, state, detail)
    except Exception:  # pragma: no cover - progress must never break intake
        pass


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


def load_from_github(url: str, on_stage: StageCallback | None = None) -> SourceTree:
    """Fetch a public GitHub repository and read its text files.

    A shallow clone is tried first. When the clone is too slow or the network
    fails, GitHub's own ZIP of the default branch is downloaded instead and
    read with exactly the same safety checks as an uploaded ZIP. A repository
    that does not exist or is not public is reported as such and no fallback
    is attempted.
    """
    slug = parse_github_url(url)
    clone_url = f"https://github.com/{slug}.git"
    workdir = tempfile.mkdtemp(prefix="shipsafe-clone-")
    try:
        _announce(on_stage, STAGE_CONNECT, "running")
        reachable = _probe(clone_url, workdir)
        _announce(on_stage, STAGE_CONNECT, "done")

        destination = Path(workdir) / "repo"
        mode = FETCH_ZIP
        if reachable:
            _announce(on_stage, STAGE_FETCH, "running", FETCH_CLONE)
            try:
                _clone(clone_url, destination, workdir)
            except IntakeError as error:
                if error.reason not in {"clone_timeout", "network_failed"}:
                    raise
                # Slow or unreachable: fall back to GitHub's ZIP.
                mode = FETCH_ZIP
            else:
                _announce(on_stage, STAGE_FETCH, "done", FETCH_CLONE)
                return _read_directory(
                    destination, source=f"github:{slug}", on_stage=on_stage
                )

        _announce(on_stage, STAGE_FETCH, "running", FETCH_ZIP)
        data = _download_zip(slug)
        _announce(on_stage, STAGE_FETCH, "done", FETCH_ZIP)
        tree = load_from_zip(
            data,
            source=f"github:{slug}",
            on_stage=on_stage,
            strip_wrapper=True,
        )
        _add_note(
            tree,
            "GitHub's ZIP download was used because cloning was slow or the "
            "network failed.",
        )
        return tree
    finally:
        remove_tree(workdir)


def _git_environment(home: str) -> dict[str, str]:
    """A hardened environment: no prompts, no user configuration, no LFS."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C",
        # Git must never stop and wait for a password.
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/true",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "https",
        # Large-file objects are never downloaded: a repository must not be
        # able to make ShipSafe pull gigabytes through a filter.
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }


def _run_command(
    command: list[str], environment: dict[str, str], cwd: str, timeout: int
) -> tuple[int, str]:
    """Run one git command, killing its whole process group on timeout.

    ``git`` starts helper processes. Killing only the parent would leave them
    running after a failed clone, so the command runs in its own process group
    and the group is killed.
    """
    try:
        process = subprocess.Popen(
            command,
            env=environment,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except FileNotFoundError as error:
        raise IntakeError("git_missing", "git is not installed on the server.") from error
    try:
        _, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        _kill_group(process)
        raise _CommandTimeout from error
    return process.returncode, stderr.decode("utf-8", "replace")


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):  # pragma: no cover
        process.kill()
    try:
        process.communicate(timeout=10)
    except (subprocess.TimeoutExpired, ValueError):  # pragma: no cover
        pass


def _classify(stderr: str) -> str:
    """``"not_found"``, ``"network"`` or ``"failed"`` from git's own wording."""
    lowered = stderr.lower()
    if any(marker in lowered for marker in _NOT_FOUND_MARKERS):
        return "not_found"
    # git quotes the URL in between: "repository 'https://…' not found".
    if "not found" in lowered and ("repository" in lowered or "repo" in lowered):
        return "not_found"
    if any(marker in lowered for marker in _NETWORK_MARKERS):
        return "network"
    return "failed"


def _probe(clone_url: str, workdir: str) -> bool:
    """True when the repository can be reached, False when the network failed.

    A repository that does not exist or is not public raises, so the reader
    gets a clear message instead of a clone error.
    """
    command = [
        "git",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.followRedirects=false",
        "ls-remote",
        "--exit-code",
        "--heads",
        "--",
        clone_url,
    ]
    try:
        code, stderr = _run_command(
            command, _git_environment(workdir), workdir, PROBE_TIMEOUT_SECONDS
        )
    except _CommandTimeout as error:
        # A probe that times out means the network is slow, not that the
        # repository is missing. The ZIP fallback is tried instead.
        return False
    if code in (0, 2):
        # 2 means "reachable, but no branch matched", which is an empty
        # repository rather than a missing one.
        return True
    reason = _classify(stderr)
    if reason == "not_found":
        raise IntakeError("repo_not_found", NOT_FOUND_MESSAGE)
    if reason == "network":
        return False
    raise IntakeError("clone_failed", NOT_FOUND_MESSAGE)


def _clone(clone_url: str, destination: Path, workdir: str) -> None:
    """Run a hardened, shallow clone.

    The URL is rebuilt from validated parts, so nothing the client typed
    reaches the command line. Only the https protocol is allowed, hooks are
    disabled, submodules and tags are not fetched, history is one commit deep
    and large-file objects are not downloaded.
    """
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
        # A repository's .gitattributes must not be able to make the clone
        # fail or pull large-file objects.
        "-c",
        "filter.lfs.required=false",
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
        code, stderr = _run_command(
            command, _git_environment(workdir), workdir, clone_timeout_seconds()
        )
    except _CommandTimeout as error:
        raise IntakeError("clone_timeout", TIMEOUT_MESSAGE) from error
    if code != 0:
        reason = _classify(stderr)
        if reason == "not_found":
            raise IntakeError("repo_not_found", NOT_FOUND_MESSAGE)
        raise IntakeError("network_failed", NETWORK_MESSAGE)


def _download_zip(slug: str) -> bytes:
    """Download GitHub's ZIP of the default branch.

    The host is fixed and the path is rebuilt from the validated owner/repo
    pair, so nothing the client typed chooses where the download comes from.
    The response is capped, and it is read with exactly the same checks as an
    uploaded ZIP.
    """
    host = "codeload.github.com"
    if host not in ZIP_DOWNLOAD_HOSTS:  # pragma: no cover - fixed constant
        raise IntakeError("network_failed", NETWORK_MESSAGE)
    path = f"/{slug}/zip/HEAD"
    connection: http.client.HTTPSConnection | None = None
    try:
        connection = http.client.HTTPSConnection(
            host, timeout=clone_timeout_seconds(), context=ssl.create_default_context()
        )
        connection.request(
            "GET", path, headers={"User-Agent": "ShipSafe", "Accept": "application/zip"}
        )
        response = connection.getresponse()
        if response.status == 404:
            raise IntakeError("repo_not_found", NOT_FOUND_MESSAGE)
        if response.status != 200:
            raise IntakeError("network_failed", NETWORK_MESSAGE)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > ZIP_DOWNLOAD_MAX_BYTES:
                raise IntakeError(
                    "too_large", "The ZIP of that repository is larger than the limit."
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except IntakeError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError) as error:
        raise IntakeError("network_failed", NETWORK_MESSAGE) from error
    finally:
        if connection is not None:
            connection.close()


def load_from_folder(path: str | Path, on_stage: StageCallback | None = None) -> SourceTree:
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
    return _read_directory(root.resolve(), source=f"folder:{root}", on_stage=on_stage)


def load_from_zip(
    data: bytes,
    source: str = "zip",
    on_stage: StageCallback | None = None,
    strip_wrapper: bool = False,
) -> SourceTree:
    """Read an uploaded ZIP in memory without extracting it.

    ``strip_wrapper`` removes the single top-level folder GitHub puts in its
    own ZIP downloads. It is off for an upload, because a reader's own ``app/``
    folder is part of their project and must not be renamed away.
    """
    _announce(on_stage, STAGE_READ, "running")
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

        prefix = _common_root(infos) if strip_wrapper else ""
        tree = SourceTree(source=source)
        total_bytes = 0
        for info in infos:
            name = info.filename
            if prefix:
                name = name[len(prefix) :]
            relative = _safe_zip_name(name)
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
                if _looks_binary(raw[:BINARY_PROBE_BYTES]):
                    tree.binary_files += 1
                    tree.binary_paths.add(relative)
                else:
                    tree.skipped_files += 1
                    tree.skipped_paths.add(relative)
                    _add_note(tree, "Skipped a file that is too large.")
                continue
            total_bytes += len(raw)
            if total_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise IntakeError("too_large", "The files in that ZIP are too large.")
            text = _decode(raw)
            if text is None:
                tree.binary_files += 1
                tree.binary_paths.add(relative)
                continue
            tree.files.append(SourceFile(path=relative, text=text))
        _finish(tree, on_stage)
        return tree


def _common_root(infos: list[zipfile.ZipInfo]) -> str:
    """The single top-level folder GitHub wraps its ZIP in, or ``""``.

    Only a prefix every entry shares is removed, and only when every entry
    lives below it, so a path can never be changed into a different one.
    """
    if not infos:
        return ""
    names = [info.filename for info in infos]
    firsts = {name.split("/", 1)[0] for name in names}
    if len(firsts) != 1:
        return ""
    if any("/" not in name for name in names):
        return ""
    return f"{firsts.pop()}/"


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


def _read_directory(
    root: Path, source: str, on_stage: StageCallback | None = None
) -> SourceTree:
    """Walk a cloned directory, skipping links, ignored folders and big files."""
    _announce(on_stage, STAGE_READ, "running")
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
            try:
                with path.open("rb") as handle:
                    head = handle.read(BINARY_PROBE_BYTES)
            except OSError:
                tree.skipped_files += 1
                tree.skipped_paths.add(relative)
                continue
            if _looks_binary(head):
                tree.binary_files += 1
                tree.binary_paths.add(relative)
            else:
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
            tree.binary_files += 1
            tree.binary_paths.add(relative)
            continue
        tree.files.append(SourceFile(path=relative, text=text))
    _finish(tree, on_stage)
    return tree


def _finish(tree: SourceTree, on_stage: StageCallback | None) -> None:
    """Add the note about non-text files and report the real file count."""
    if tree.binary_files:
        _add_note(
            tree,
            f"{tree.binary_files} file(s) are not text - images, archives or "
            "compiled output - so no scanner could read them.",
        )
    _announce(on_stage, STAGE_READ, "done", str(len(tree.files)))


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


def _looks_binary(head: bytes) -> bool:
    """True when the first bytes of a file show it is not text."""
    return b"\x00" in head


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
