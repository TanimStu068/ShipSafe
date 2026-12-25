"""Tests for safe intake: GitHub URL validation, ZIP handling and limits."""

from __future__ import annotations

import io
import stat
import zipfile
from pathlib import Path

import pytest

from app.config import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_SOURCE_BYTES,
    MAX_UPLOAD_BYTES,
)
from app.fetch import (
    IntakeError,
    SourceFile,
    SourceTree,
    load_from_zip,
    parse_github_url,
)


def build_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def build_zip_with_raw_entries(entries: list[tuple[zipfile.ZipInfo, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for info, content in entries:
            archive.writestr(info, content)
    return buffer.getvalue()


# --- GitHub URL validation -------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo",
        "https://github.com/owner/repo.git",
        "https://www.github.com/owner/repo/",
        "  https://github.com/owner/repo  ",
    ],
)
def test_accepted_github_urls(url: str) -> None:
    assert parse_github_url(url) == "owner/repo"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "git@github.com:owner/repo.git",
        "ssh://github.com/owner/repo",
        "file:///etc/passwd",
        "ftp://github.com/owner/repo",
    ],
)
def test_non_https_schemes_are_refused(url: str) -> None:
    with pytest.raises(IntakeError) as error:
        parse_github_url(url)
    assert error.value.reason == "bad_scheme"


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/owner/repo",
        "https://example.com/owner/repo",
        "https://github.com.evil.test/owner/repo",
        "https://notgithub.com/owner/repo",
        "https://127.0.0.1/owner/repo",
        "https://github.com@evil.test/owner/repo",
    ],
)
def test_other_hosts_are_refused(url: str) -> None:
    with pytest.raises(IntakeError):
        parse_github_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner",
        "https://github.com/",
        "https://github.com/owner/repo/tree/main",
        "https://github.com/owner/repo/blob/main/app.py",
        "https://github.com/a/b/c/d",
    ],
)
def test_wrong_path_shapes_are_refused(url: str) -> None:
    with pytest.raises(IntakeError) as error:
        parse_github_url(url)
    assert error.value.reason == "bad_path"


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo?x=1",
        "https://github.com/owner/repo#frag",
        "https://github.com:8443/owner/repo",
        "https://user:pass@github.com/owner/repo",
    ],
)
def test_query_fragment_port_and_credentials_are_refused(url: str) -> None:
    with pytest.raises(IntakeError):
        parse_github_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/../etc",
        "https://github.com/owner/..",
        "https://github.com/owner/-repo",
        "https://github.com/own er/repo",
        "https://github.com/owner/repo;rm -rf /",
        "https://github.com/owner/repo$(id)",
        "https://github.com/owner/repo`id`",
        "https://github.com/owner/repo\nhttps://evil.test",
    ],
)
def test_path_tricks_in_urls_are_refused(url: str) -> None:
    with pytest.raises(IntakeError):
        parse_github_url(url)


def test_overlong_url_is_refused() -> None:
    with pytest.raises(IntakeError) as error:
        parse_github_url("https://github.com/" + "a" * 400 + "/repo")
    assert error.value.reason == "bad_url"


# --- ZIP intake ------------------------------------------------------------


def test_zip_is_read_without_writing_to_disk(tmp_path: Path) -> None:
    data = build_zip({"app.py": "print('hello')\n", "pkg/util.js": "const a = 1;\n"})
    before = set(tmp_path.iterdir())
    tree = load_from_zip(data)
    assert {item.path for item in tree.files} == {"app.py", "pkg/util.js"}
    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize(
    "name",
    [
        "../evil.py",
        "../../etc/passwd",
        "pkg/../../evil.py",
        "/absolute/evil.py",
        "C:\\windows\\evil.py",
        "pkg\\evil.py",
    ],
)
def test_zip_path_traversal_entries_are_skipped(name: str) -> None:
    tree = load_from_zip(build_zip({name: "SECRET = 1\n", "safe.py": "ok = 1\n"}))
    paths = {item.path for item in tree.files}
    assert "safe.py" in paths
    assert len(paths) == 1
    assert tree.skipped_files == 1


def test_symlink_entry_is_skipped() -> None:
    info = zipfile.ZipInfo("link.py")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    data = build_zip_with_raw_entries(
        [(info, b"/etc/passwd"), (zipfile.ZipInfo("real.py"), b"ok = 1\n")]
    )
    tree = load_from_zip(data)
    assert [item.path for item in tree.files] == ["real.py"]
    assert tree.skipped_files == 1


def test_absolute_and_dot_paths_are_normalised_or_skipped() -> None:
    tree = load_from_zip(build_zip({"./app.py": "a = 1\n", "pkg/./b.py": "b = 2\n"}))
    assert {item.path for item in tree.files} == {"app.py", "pkg/b.py"}


def test_ignored_directories_are_not_read() -> None:
    tree = load_from_zip(
        build_zip(
            {
                "node_modules/left-pad/index.js": "module.exports = 1;\n",
                ".git/config": "[core]\n",
                "app.py": "ok = 1\n",
            }
        )
    )
    assert [item.path for item in tree.files] == ["app.py"]
    assert tree.skipped_files == 0


def test_binary_file_is_not_read_but_does_not_make_the_scan_incomplete() -> None:
    """No scanner reads binary content, so counting it as skipped was wrong.

    Counting it made every repository with an image "Scan incomplete", which
    hid the scans that really did not finish.
    """
    data = build_zip_with_raw_entries(
        [
            (zipfile.ZipInfo("image.bin"), b"\x00\x01\x02binary"),
            (zipfile.ZipInfo("app.py"), b"ok = 1\n"),
        ]
    )
    tree = load_from_zip(data)
    assert [item.path for item in tree.files] == ["app.py"]
    assert tree.skipped_files == 0
    assert tree.binary_files == 1
    assert tree.binary_paths == {"image.bin"}
    assert any("not text" in note for note in tree.notes)


def test_upload_larger_than_limit_is_refused() -> None:
    data = b"PK\x03\x04" + b"0" * (MAX_UPLOAD_BYTES + 1)
    with pytest.raises(IntakeError) as error:
        load_from_zip(data)
    assert error.value.reason == "too_large"


def test_single_file_larger_than_limit_is_skipped() -> None:
    oversized = "a" * (MAX_FILE_BYTES + 10)
    tree = load_from_zip(build_zip({"big.py": oversized, "small.py": "ok = 1\n"}))
    assert [item.path for item in tree.files] == ["small.py"]
    assert tree.skipped_files == 1


def test_too_many_files_is_refused() -> None:
    entries = {f"file{i}.py": "ok = 1\n" for i in range(MAX_FILES + 1)}
    with pytest.raises(IntakeError) as error:
        load_from_zip(build_zip(entries))
    assert error.value.reason == "too_many_files"


def test_total_size_over_limit_is_refused() -> None:
    # Each file fits the per-file limit, but together they pass the total limit.
    chunk = "0" * MAX_FILE_BYTES
    needed = MAX_TOTAL_SOURCE_BYTES // MAX_FILE_BYTES + 1
    entries = {f"file{i}.txt": chunk for i in range(needed)}
    with pytest.raises(IntakeError) as error:
        load_from_zip(build_zip(entries))
    assert error.value.reason == "too_large"


def test_entry_with_a_lying_size_header_is_still_bounded() -> None:
    # zipfile rewrites file_size when the entry is written, so a header cannot
    # be trusted to be small. The read cap is what bounds memory here.
    info = zipfile.ZipInfo("claims-small.py")
    info.file_size = 1
    data = build_zip_with_raw_entries([(info, b"ok = 1\n")])
    tree = load_from_zip(data)
    assert [item.path for item in tree.files] == ["claims-small.py"]


@pytest.mark.parametrize("data", [b"", b"not a zip at all", b"PK\x03\x04broken"])
def test_non_zip_upload_is_refused(data: bytes) -> None:
    with pytest.raises(IntakeError) as error:
        load_from_zip(data)
    assert error.value.reason in {"not_a_zip", "too_large"}


def test_zip_bomb_ratio_is_bounded_by_the_file_limit() -> None:
    # A highly compressible file still has to fit the per-file limit once read.
    tree = load_from_zip(build_zip({"bomb.txt": "0" * (MAX_FILE_BYTES + 1)}))
    assert tree.files == []
    assert tree.skipped_files == 1


def test_source_tree_holds_only_text() -> None:
    tree = SourceTree(source="zip", files=[SourceFile("a.py", "ok = 1\n")])
    assert tree.files[0].path == "a.py"
    assert tree.files[0].text == "ok = 1\n"
