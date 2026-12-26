"""Tests for the temporary code ShipSafe keeps, and the downloads built from it.

Nothing here writes to disk: the trees and the ZIPs are held in memory, expire
on a short clock, and are deleted as soon as they do.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from app.artifacts import (
    ArtifactUnavailable,
    FixZipStore,
    MAX_ZIP_BYTES,
    TEMPORARY_CODE_TTL_SECONDS,
    TemporaryTreeStore,
    build_fixed_zip,
    build_project_zip,
    build_zip_bytes,
    project_zip_filename,
    zip_filename,
)
from app.fetch import SourceFile, SourceTree

OLD = "def export(filename):\n    return eval(filename)\n"
NEW = "def export(filename):\n    return filename\n"


def tree() -> SourceTree:
    return SourceTree(
        source="zip",
        files=[
            SourceFile(path="app/report.py", text=OLD),
            SourceFile(path="app/main.py", text="print('hi')\n"),
        ],
    )


def names(data: bytes) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return sorted(archive.namelist())


def text_in(data: bytes, name: str) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return archive.read(name).decode("utf-8")


# --- the downloads ----------------------------------------------------------


def test_the_zip_holds_every_file_of_the_tree() -> None:
    assert names(build_zip_bytes(tree())) == ["app/main.py", "app/report.py"]


def test_the_fixed_zip_replaces_only_the_file_that_was_fixed() -> None:
    data = build_fixed_zip(tree(), "app/report.py", NEW)
    assert text_in(data, "app/report.py") == NEW
    assert text_in(data, "app/main.py") == "print('hi')\n"


def test_building_the_fixed_zip_never_changes_the_original_tree() -> None:
    original = tree()
    build_fixed_zip(original, "app/report.py", NEW)
    assert original.files[0].text == OLD


def test_an_oversized_zip_is_refused_rather_than_built() -> None:
    huge = SourceTree(
        source="zip",
        files=[SourceFile(path="big.txt", text="x" * (MAX_ZIP_BYTES + 1))],
    )
    with pytest.raises(ArtifactUnavailable):
        build_zip_bytes(huge)


def test_the_download_filename_is_built_from_the_fixed_file() -> None:
    assert zip_filename("app/report.py") == "shipsafe-fixed-report.py.zip"


# --- the whole project ------------------------------------------------------


def test_the_project_zip_holds_every_fixed_file_and_leaves_the_rest_alone() -> None:
    data = build_project_zip(
        tree(), {"app/report.py": NEW, "app/main.py": "print('bye')\n"}
    )
    assert names(data) == ["app/main.py", "app/report.py"]
    assert text_in(data, "app/report.py") == NEW
    assert text_in(data, "app/main.py") == "print('bye')\n"


def test_the_project_zip_of_an_unchanged_project_is_the_scanned_code() -> None:
    data = build_project_zip(tree(), {})
    assert text_in(data, "app/report.py") == OLD
    assert text_in(data, "app/main.py") == "print('hi')\n"


def test_building_the_project_zip_never_changes_the_original_tree() -> None:
    original = tree()
    build_project_zip(original, {"app/report.py": NEW})
    assert original.files[0].text == OLD


def test_the_project_filename_is_built_from_the_repository_name() -> None:
    assert project_zip_filename("github:octocat/Hello-World") == "shipsafe-Hello-World.zip"
    assert project_zip_filename("zip") == "shipsafe-project.zip"
    assert project_zip_filename("demo:planted-flaws") == "shipsafe-project.zip"


def test_the_project_filename_holds_no_character_outside_a_plain_set() -> None:
    assert project_zip_filename('github:owner/re"po\nrt') == "shipsafe-report.zip"


# --- the temporary code -----------------------------------------------------


def test_the_expiry_is_short() -> None:
    assert TEMPORARY_CODE_TTL_SECONDS <= 15 * 60


def test_a_tree_is_readable_while_it_is_held() -> None:
    store = TemporaryTreeStore()
    store.put("scan-1", tree())
    assert store.get("scan-1") is not None


def test_an_expired_tree_is_deleted() -> None:
    store = TemporaryTreeStore(ttl_seconds=0)
    store.put("scan-1", tree())
    assert store.get("scan-1") is None
    assert len(store) == 0


def test_the_store_keeps_only_its_cap_of_trees() -> None:
    store = TemporaryTreeStore(max_entries=2)
    for key in ("a", "b", "c"):
        store.put(key, tree())
    assert len(store) == 2
    assert store.get("a") is None


def test_a_tree_can_be_deleted_at_once() -> None:
    store = TemporaryTreeStore()
    store.put("scan-1", tree())
    store.delete("scan-1")
    assert store.get("scan-1") is None


# --- the fixed ZIPs ---------------------------------------------------------


def test_a_fixed_zip_is_readable_while_it_is_held() -> None:
    store = FixZipStore()
    store.add("fix-1", b"zip-bytes", "shipsafe-fixed-report.py.zip")
    assert store.get("fix-1") == (b"zip-bytes", "shipsafe-fixed-report.py.zip")


def test_an_expired_fixed_zip_is_deleted() -> None:
    store = FixZipStore(ttl_seconds=0)
    store.add("fix-1", b"zip-bytes", "name.zip")
    assert store.get("fix-1") is None


def test_an_unknown_fixed_zip_is_not_found() -> None:
    assert FixZipStore().get("nope") is None
