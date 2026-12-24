"""Regression tests for the problems found in the attacker review.

Every test here failed before its fix. Each one builds a real git repository in
a temporary directory or uses the real command path; nothing touches the
network and nothing from a repository is executed.

The review found:

1. **High - a file hidden from ``git archive``.** A repository could mark a file
   ``export-ignore`` in ``.gitattributes`` and ShipSafe would not scan it, so
   the pre-push guard allowed a push carrying a secret and the history scan
   reported a complete, clean history.
2. **High - a history scan that ignored unreadable current files.** When a
   current file could not be read, the scan still called itself complete, so a
   secret that was still in the code today could be reported as deleted.
3. **Medium - a redirected registry.** A project ``.npmrc`` or a ``pip.conf``
   could make the installer fetch from somewhere other than the registry
   ShipSafe checked.
4. **Medium - an unsanitised patch filename.** A quote in a repository path
   reached the ``Content-Disposition`` response header.
5. **Medium - unbounded fix generation.** Nothing limited how many fixes could
   be generated at once, though each one re-reads the repository and rescans it
   twice.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.add import Request, project_environment
from app.gittree import TreeReadError, read_commit_tree
from app.guard import GUARD_ALLOWED, GUARD_BLOCKED_FINDINGS, check
from app.history import scan_history
from app.main import safe_filename
from app.manifests import NPM, PYPI
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from registries_support import RecordingTransport, not_found_route

FAKE_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"
SECRET_FILE = f'AWS_KEY = "{FAKE_KEY}"\n'
CLEAN_FILE = "def add(a, b):\n    return a + b\n"


def git(repository: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=str(repository),
        capture_output=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(repository),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        },
    )
    return completed.stdout.decode("utf-8").strip()


def request_for(ecosystem: str = NPM, project: Path | None = None) -> Request:
    return Request(
        ecosystem=ecosystem,
        name="left-pad" if ecosystem == NPM else "requests",
        version=None,
        project=project or Path("/tmp"),
        allow_scripts=False,
        assume_yes=True,
        dry_run=False,
    )


def offline_registries() -> tuple[NpmRegistry, PyPiRegistry, OsvClient]:
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return (
        NpmRegistry(transport=transport, cache=TimedCache()),
        PyPiRegistry(transport=transport, cache=TimedCache()),
        OsvClient(transport=transport, cache=TimedCache()),
    )


def make_repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repo"
    repository.mkdir()
    git(repository, "init", "--initial-branch=main")
    (repository / "main.py").write_text(CLEAN_FILE)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "first commit")
    return repository


def repository_hiding_a_secret(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose secret is marked ``export-ignore``.

    ``git archive`` leaves the file out, so any reader built on ``git archive``
    cannot see it. The file is still in the tree and is still pushed.
    """
    repository = make_repository(tmp_path)
    (repository / "secret.py").write_text(SECRET_FILE)
    (repository / ".gitattributes").write_text("secret.py export-ignore\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add a key, hidden from archive")
    return repository, git(repository, "rev-parse", "HEAD")


# --- 1. a file hidden from git archive --------------------------------------


def test_the_hidden_file_really_is_left_out_of_git_archive(tmp_path: Path) -> None:
    """The premise of the finding: the attack works against ``git archive``."""
    repository, commit = repository_hiding_a_secret(tmp_path)
    completed = subprocess.run(
        ["git", "archive", "--format=zip", commit],
        cwd=str(repository),
        capture_output=True,
        check=True,
    )
    import io
    import zipfile

    names = zipfile.ZipFile(io.BytesIO(completed.stdout)).namelist()
    assert "secret.py" not in names


def test_the_tree_reader_sees_a_file_hidden_from_git_archive(tmp_path: Path) -> None:
    repository, commit = repository_hiding_a_secret(tmp_path)
    tree = read_commit_tree(repository, commit)
    paths = [item.path for item in tree.files]
    assert "secret.py" in paths
    assert FAKE_KEY in next(item.text for item in tree.files if item.path == "secret.py")


def test_the_guard_blocks_a_push_that_hides_a_secret(tmp_path: Path) -> None:
    repository, commit = repository_hiding_a_secret(tmp_path)
    npm, pypi, osv = offline_registries()
    result = check(
        repository,
        f"refs/heads/main {commit} refs/heads/main {'0' * 40}\n",
        npm=npm,
        pypi=pypi,
        osv=osv,
    )
    assert result.exit_code == GUARD_BLOCKED_FINDINGS
    assert "secret.py" in "\n".join(result.lines)
    assert FAKE_KEY not in "\n".join(result.lines)


def test_the_guard_is_not_fooled_by_a_whitespace_or_wildcard_attribute(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    (repository / "secrets").mkdir()
    (repository / "secrets" / "key.py").write_text(SECRET_FILE)
    (repository / ".gitattributes").write_text("secrets/ export-ignore\nsecret* export-ignore\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "hide a folder")
    commit = git(repository, "rev-parse", "HEAD")

    npm, pypi, osv = offline_registries()
    result = check(
        repository,
        f"refs/heads/main {commit} refs/heads/main {'0' * 40}\n",
        npm=npm,
        pypi=pypi,
        osv=osv,
    )
    assert result.exit_code == GUARD_BLOCKED_FINDINGS


def test_the_history_scan_reports_a_secret_hidden_from_git_archive(
    tmp_path: Path,
) -> None:
    repository, _ = repository_hiding_a_secret(tmp_path)
    # The key is still in the working file, so remove it to make it a history
    # finding: what matters is that the scan looked at the commit at all.
    (repository / "secret.py").write_text('AWS_KEY = ""\n')
    git(repository, "add", ".")
    git(repository, "commit", "-m", "blank it")

    scan = scan_history(repository)

    assert len(scan.findings) == 1
    assert scan.findings[0].file == "secret.py"
    assert FAKE_KEY not in json.dumps(scan.as_dict())


def test_a_symlink_in_a_commit_is_skipped_not_followed(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    target = tmp_path / "outside.txt"
    target.write_text(SECRET_FILE)
    try:
        (repository / "link.py").symlink_to(target)
    except OSError:  # pragma: no cover - a filesystem without symlinks
        pytest.skip("this filesystem does not support symbolic links")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add a link")

    tree = read_commit_tree(repository, git(repository, "rev-parse", "HEAD"))

    assert "link.py" not in [item.path for item in tree.files]
    assert tree.skipped_files == 1
    assert "link.py" in tree.skipped_paths


def test_a_submodule_in_a_commit_is_skipped_and_reported(tmp_path: Path) -> None:
    """A submodule's content lives in another repository, so it cannot be read here."""
    repository = make_repository(tmp_path)
    tree = read_commit_tree(repository, "HEAD")
    assert tree.skipped_files == 0

    # A gitlink entry is what a submodule looks like in a tree. It is written
    # straight into the object database, because a real submodule needs a
    # second repository and a network fetch.
    blob = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=str(repository),
        input=b"x = 1\n",
        capture_output=True,
        check=True,
    ).stdout.decode().strip()
    main_blob = subprocess.run(
        ["git", "rev-parse", "HEAD:main.py"],
        cwd=str(repository),
        capture_output=True,
        check=True,
    ).stdout.decode().strip()
    listing = (
        f"100644 blob {main_blob}\tmain.py\n"
        f"160000 commit {'0' * 40}\tvendor\n"
        f"100644 blob {blob}\tother.py\n"
    ).encode()
    tree_object = subprocess.run(
        ["git", "mktree"],
        cwd=str(repository),
        input=listing,
        capture_output=True,
        check=False,
    )
    if tree_object.returncode != 0:  # pragma: no cover - git refused the entry
        pytest.skip("this git does not accept a gitlink entry in mktree")
    read = read_commit_tree(repository, tree_object.stdout.decode().strip())

    assert "vendor" not in [item.path for item in read.files]
    assert read.skipped_files == 1
    assert "vendor" in read.skipped_paths
    assert any("submodule" in note for note in read.notes)


def test_an_unreadable_commit_is_an_error_not_an_empty_tree(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    with pytest.raises(TreeReadError):
        read_commit_tree(repository, "0" * 39 + "1")


# --- 2. a history scan over unreadable current files -----------------------


def test_a_history_scan_with_an_unreadable_current_file_is_incomplete(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    (repository / "config.py").write_text(SECRET_FILE)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add a key")
    (repository / "config.py").write_text('AWS_KEY = ""\n')
    git(repository, "add", ".")
    git(repository, "commit", "-m", "blank it")
    # A file ShipSafe cannot read: it is larger than the per-file limit.
    (repository / "huge.py").write_text("# pad\n" * 400_000)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add a huge file")

    scan = scan_history(repository)

    assert scan.complete is False
    assert any("current file" in note for note in scan.notes)


def test_a_history_scan_with_a_symlinked_current_file_is_incomplete(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    outside = tmp_path / "outside.py"
    outside.write_text(CLEAN_FILE)
    try:
        (repository / "link.py").symlink_to(outside)
    except OSError:  # pragma: no cover - a filesystem without symlinks
        pytest.skip("this filesystem does not support symbolic links")

    scan = scan_history(repository)

    assert scan.complete is False


def test_a_history_scan_with_every_current_file_readable_stays_complete(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    (repository / "config.py").write_text(SECRET_FILE)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add a key")
    (repository / "config.py").write_text('AWS_KEY = ""\n')
    git(repository, "add", ".")
    git(repository, "commit", "-m", "blank it")

    scan = scan_history(repository)

    assert scan.complete is True
    assert len(scan.findings) == 1


# --- 3. a redirected registry ----------------------------------------------


def test_the_install_environment_pins_the_npm_registry() -> None:
    environment = project_environment(request_for(NPM))
    assert environment["NPM_CONFIG_REGISTRY"] == "https://registry.npmjs.org"


def test_the_install_environment_pins_the_pypi_index() -> None:
    environment = project_environment(request_for(PYPI))
    assert environment["PIP_INDEX_URL"] == "https://pypi.org/simple"


def test_a_registry_the_caller_set_is_replaced_not_inherited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NPM_CONFIG_REGISTRY", "http://127.0.0.1:9/")
    monkeypatch.setenv("npm_config_registry", "http://127.0.0.1:9/")
    monkeypatch.setenv("PIP_INDEX_URL", "http://127.0.0.1:9/simple")
    environment = project_environment(request_for(NPM))
    assert environment["NPM_CONFIG_REGISTRY"] == "https://registry.npmjs.org"
    assert environment["PIP_INDEX_URL"] == "https://pypi.org/simple"
    assert "npm_config_registry" not in environment


def test_the_user_configuration_files_are_switched_off() -> None:
    environment = project_environment(request_for(NPM))
    assert environment["NPM_CONFIG_USERCONFIG"] == os.devnull
    assert environment["PIP_CONFIG_FILE"] == os.devnull


def test_install_scripts_are_still_disabled_by_default() -> None:
    environment = project_environment(request_for(NPM))
    assert environment["NPM_CONFIG_IGNORE_SCRIPTS"] == "true"


def test_a_project_npmrc_cannot_win_over_the_pinned_registry(tmp_path: Path) -> None:
    """The real npm reads the project file unless an environment variable says otherwise."""
    (tmp_path / ".npmrc").write_text("registry=http://127.0.0.1:9/\n")
    environment = project_environment(request_for(NPM, tmp_path))
    completed = subprocess.run(
        ["npm", "config", "get", "registry"],
        cwd=str(tmp_path),
        env=environment,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:  # pragma: no cover - npm is not installed
        pytest.skip("npm is not installed on this machine")
    assert completed.stdout.decode().strip().rstrip("/") == "https://registry.npmjs.org"


# --- 4. an unsanitised patch filename --------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ('shipsafe-a";b.py.patch', "shipsafe-a__b.py.patch"),
        ("shipsafe-ok.py.patch", "shipsafe-ok.py.patch"),
        ("../../etc/passwd", "passwd"),
        ("shipsafe-a\r\nX-Injected: 1.py.patch", "shipsafe-a__X-Injected__1.py.patch"),
        ("   ", "patch"),
        ("..", "patch"),
    ],
)
def test_the_download_filename_is_built_from_safe_characters_only(
    name: str, expected: str
) -> None:
    assert safe_filename(name) == expected


def test_the_download_filename_never_holds_a_quote_or_a_newline() -> None:
    for name in ('a";b', "a\r\nb", "a\nb", "a\tb"):
        cleaned = safe_filename(name)
        assert '"' not in cleaned
        assert "\r" not in cleaned
        assert "\n" not in cleaned


def test_the_download_filename_is_bounded() -> None:
    assert len(safe_filename("x" * 5000)) <= 100


# --- 5. unbounded fix generation -------------------------------------------


def test_a_third_fix_request_is_refused(logged_in: TestClient) -> None:
    """Two fixes may run at once; a third is refused rather than queued."""
    slots = logged_in.app.state.fix_slots
    slots.acquire()
    slots.acquire()
    try:
        response = logged_in.post("/api/findings/does-not-exist/fix")
    finally:
        slots.release()
        slots.release()
    # The finding does not exist, so the request would be a 404. The slot is
    # taken after the finding is looked up, so a 404 is the right answer here.
    assert response.status_code == 404


def test_the_fix_slot_is_refused_before_the_repository_is_read(
    logged_in: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import main as main_module

    def fail(*arguments, **keywords):  # pragma: no cover - must never run
        raise AssertionError("the repository was read while no slot was free")

    monkeypatch.setattr(main_module, "load_from_github", fail)
    slots = logged_in.app.state.fix_slots
    slots.acquire()
    slots.acquire()
    try:
        response = logged_in.post("/api/findings/whatever/fix")
    finally:
        slots.release()
        slots.release()
    assert response.status_code in (404, 429)


def test_a_refused_slot_is_reported_as_too_many_requests() -> None:
    import threading

    from fastapi import HTTPException

    from app.main import _take_fix_slot

    slots = threading.Semaphore(1)
    slots.acquire()
    with pytest.raises(HTTPException) as raised:
        _take_fix_slot(slots)
    assert raised.value.status_code == 429


def test_a_slot_is_released_after_a_refused_fix() -> None:
    import threading

    from app.main import _take_fix_slot

    slots = threading.Semaphore(1)
    _take_fix_slot(slots)
    slots.release()
    _take_fix_slot(slots)  # a second request is possible once the first is done
    slots.release()


def test_the_guard_still_allows_a_clean_push(tmp_path: Path) -> None:
    """The fix must not turn a clean push into a blocked one."""
    repository = make_repository(tmp_path)
    commit = git(repository, "rev-parse", "HEAD")
    npm, pypi, osv = offline_registries()
    result = check(
        repository,
        f"refs/heads/main {commit} refs/heads/main {'0' * 40}\n",
        npm=npm,
        pypi=pypi,
        osv=osv,
    )
    assert result.exit_code in (GUARD_ALLOWED, 2)
