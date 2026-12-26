"""Temporary code ShipSafe keeps for a short time, and the downloads built from it.

Uploaded code is read in memory and never written to disk. It used to be
dropped the moment its scan ended, which meant a fix could not be produced for
an uploaded ZIP at all. It is now kept in memory for a short expiry so a patch
and a fixed ZIP can be offered, and it is deleted when that expiry passes.

What this module holds:

- :class:`TemporaryTreeStore` - the uploaded trees, in memory, with a short
  time to live and a small cap;
- :class:`FixZipStore` - the fixed ZIPs built from them, with the same short
  expiry, because a ZIP of the code is temporary code too;
- :func:`build_zip_bytes` and :func:`build_fixed_zip` - the downloads.

Nothing here writes to disk, runs anything, or talks to a remote repository.
ShipSafe never pushes a change anywhere: a fixed ZIP is a download the reader
applies themselves.
"""

from __future__ import annotations

import io
import threading
import time
import zipfile
from pathlib import Path

from .config import MAX_UPLOAD_BYTES
from .fetch import SourceFile, SourceTree

# Short on purpose. The code is kept only long enough for a reader to press
# "Fix with AI" and download the result, and then it is gone.
TEMPORARY_CODE_TTL_SECONDS = 10 * 60

MAX_TEMPORARY_TREES = 10
MAX_FIX_ZIPS = 5

# A produced ZIP is bounded by the same limit as an upload, so a download can
# never be larger than what ShipSafe would have accepted in the first place.
MAX_ZIP_BYTES = MAX_UPLOAD_BYTES

ZIP_UNAVAILABLE_MESSAGE = (
    "The fixed ZIP is too large for ShipSafe to build, so download the patch "
    "and apply it with git apply instead."
)


class ArtifactUnavailable(Exception):
    """A download could not be built, with a message that is safe to show."""


def _with_file(tree: SourceTree, path: str, text: str) -> SourceTree:
    """A copy of the tree with one file replaced. The original is never touched."""
    return SourceTree(
        source=tree.source,
        files=[
            item if item.path != path else SourceFile(path=item.path, text=text)
            for item in tree.files
        ],
        skipped_files=tree.skipped_files,
        notes=list(tree.notes),
        skipped_paths=set(tree.skipped_paths),
        binary_files=tree.binary_files,
        binary_paths=set(tree.binary_paths),
    )


def build_zip_bytes(tree: SourceTree) -> bytes:
    """The tree as a ZIP archive, built in memory and never written to disk."""
    if sum(len(item.text.encode("utf-8")) for item in tree.files) > MAX_ZIP_BYTES:
        raise ArtifactUnavailable(ZIP_UNAVAILABLE_MESSAGE)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in tree.files:
            archive.writestr(item.path, item.text.encode("utf-8"))
    data = buffer.getvalue()
    if len(data) > MAX_ZIP_BYTES:
        raise ArtifactUnavailable(ZIP_UNAVAILABLE_MESSAGE)
    return data


def build_fixed_zip(tree: SourceTree, path: str, new_text: str) -> bytes:
    """The tree with one file replaced, as a ZIP the reader downloads."""
    return build_zip_bytes(_with_file(tree, path, new_text))


def build_project_zip(tree: SourceTree, changes: dict[str, str]) -> bytes:
    """The tree with every fixed file replaced, as one ZIP the reader downloads.

    ``changes`` maps a project-relative path to the text a proven fix produced
    for it. The original tree is never changed.
    """
    return build_zip_bytes(
        SourceTree(
            source=tree.source,
            files=[
                item if item.path not in changes else SourceFile(path=item.path, text=changes[item.path])
                for item in tree.files
            ],
            skipped_files=tree.skipped_files,
            notes=list(tree.notes),
            skipped_paths=set(tree.skipped_paths),
            binary_files=tree.binary_files,
            binary_paths=set(tree.binary_paths),
        )
    )


class TemporaryTreeStore:
    """Bounded, thread-safe store of uploaded trees, kept only for a short time.

    The tree is held in memory. Nothing is written to disk, and an entry is
    deleted as soon as its expiry passes or the cap pushes it out, so uploaded
    code does not outlive the reader's visit.
    """

    def __init__(
        self,
        max_entries: int = MAX_TEMPORARY_TREES,
        ttl_seconds: int = TEMPORARY_CODE_TTL_SECONDS,
    ) -> None:
        self._entries: dict[str, tuple[float, SourceTree]] = {}
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds

    def put(self, key: str, tree: SourceTree) -> None:
        with self._lock:
            self._entries[key] = (time.monotonic(), tree)
            self._prune()

    def get(self, key: str) -> SourceTree | None:
        with self._lock:
            self._prune()
            entry = self._entries.get(key)
            return None if entry is None else entry[1]

    def delete(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            self._prune()
            return len(self._entries)

    def _prune(self) -> None:
        cutoff = time.monotonic() - self._ttl_seconds
        for key in [name for name, entry in self._entries.items() if entry[0] < cutoff]:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            oldest = min(self._entries, key=lambda name: self._entries[name][0])
            del self._entries[oldest]


class FixZipStore:
    """Bounded, thread-safe store of the fixed ZIPs built from a passing fix.

    A ZIP is only downloadable through this store, so a change that did not
    pass its rescan can never be fetched. It expires on the same short clock as
    the temporary code it was built from.
    """

    def __init__(
        self,
        max_entries: int = MAX_FIX_ZIPS,
        ttl_seconds: int = TEMPORARY_CODE_TTL_SECONDS,
    ) -> None:
        self._entries: dict[str, tuple[float, bytes, str]] = {}
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds

    def add(self, fix_id: str, data: bytes, filename: str) -> None:
        with self._lock:
            self._entries[fix_id] = (time.monotonic(), data, filename)
            self._prune()

    def get(self, fix_id: str) -> tuple[bytes, str] | None:
        with self._lock:
            self._prune()
            entry = self._entries.get(fix_id)
            return None if entry is None else (entry[1], entry[2])

    def _prune(self) -> None:
        cutoff = time.monotonic() - self._ttl_seconds
        for key in [name for name, entry in self._entries.items() if entry[0] < cutoff]:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            oldest = min(self._entries, key=lambda name: self._entries[name][0])
            del self._entries[oldest]


def zip_filename(path: str) -> str:
    """A download filename for the fixed ZIP of one file's project."""
    name = Path(path).name or "project"
    return f"shipsafe-fixed-{name}.zip"


def project_zip_filename(source: str) -> str:
    """A download filename for the whole project, built from its source.

    The source is ``zip``, ``demo:...`` or ``github:owner/repo``, so only the
    repository name is used and anything else falls back to a plain name.
    """
    name = source.split(":", 1)[1] if source.startswith("github:") else "project"
    name = name.rsplit("/", 1)[-1]
    safe = "".join(character for character in name if character.isalnum() or character in "._-")
    return f"shipsafe-{safe.strip('._-') or 'project'}.zip"


__all__ = [
    "ArtifactUnavailable",
    "FixZipStore",
    "MAX_FIX_ZIPS",
    "MAX_TEMPORARY_TREES",
    "MAX_ZIP_BYTES",
    "TEMPORARY_CODE_TTL_SECONDS",
    "TemporaryTreeStore",
    "build_fixed_zip",
    "build_project_zip",
    "build_zip_bytes",
    "project_zip_filename",
    "zip_filename",
]
