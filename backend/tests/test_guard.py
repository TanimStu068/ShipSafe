"""Tests for ``shipsafe guard``: the pre-push hook, the baseline and the check.

Every test builds a real git repository in a temporary directory and runs the
guard's own code path over it. The package and vulnerability scanners are given
recorded registries, so nothing touches the network.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from app.guard import (
    BASELINE_FILENAME,
    GUARD_ALLOWED,
    GUARD_BLOCKED_FINDINGS,
    GUARD_BLOCKED_INCOMPLETE,
    GUARD_CANNOT_RUN,
    ZERO_COMMIT,
    GuardError,
    add_ignore,
    check,
    install_hook,
    load_baseline,
    main,
    parse_baseline,
    parse_ref_updates,
)
from app.cli import EXIT_USAGE, main as cli_main
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from registries_support import RecordingTransport, not_found_route

FAKE_KEY = "AKIA" + "ZXCVBNMASDFGHJKL"
SECRET_FILE = f'AWS_KEY = "{FAKE_KEY}"\n'
CLEAN_FILE = "def add(a, b):\n    return a + b\n"


def offline_registries() -> tuple[NpmRegistry, PyPiRegistry, OsvClient]:
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return (
        NpmRegistry(transport=transport, cache=TimedCache()),
        PyPiRegistry(transport=transport, cache=TimedCache()),
        OsvClient(transport=transport, cache=TimedCache()),
    )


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


def make_repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repo"
    repository.mkdir()
    git(repository, "init", "--initial-branch=main")
    (repository / "main.py").write_text(CLEAN_FILE)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "first commit")
    return repository


def commit_file(repository: Path, name: str, text: str, message: str) -> str:
    (repository / name).write_text(text)
    git(repository, "add", ".")
    git(repository, "commit", "-m", message)
    return git(repository, "rev-parse", "HEAD")


def ref_line(local: str, remote: str = ZERO_COMMIT, name: str = "refs/heads/main") -> str:
    return f"{name} {local} {name} {remote}\n"


def run_check(repository: Path, local: str, remote: str = ZERO_COMMIT):
    npm, pypi, osv = offline_registries()
    return check(repository, ref_line(local, remote), npm=npm, pypi=pypi, osv=osv)


def text_of(result) -> str:
    return "\n".join(result.lines)


# --- installing the hook ----------------------------------------------------


def test_install_writes_an_executable_pre_push_hook(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    result = install_hook(repository)
    assert result.hook_path.name == "pre-push"
    assert result.hook_path.is_file()
    assert result.hook_path.stat().st_mode & 0o111
    assert "shipsafe guard install" in result.hook_path.read_text()
    assert result.baseline_created
    assert result.baseline_path.name == BASELINE_FILENAME


def test_install_never_overwrites_an_existing_hook(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    hook = repository / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    with pytest.raises(GuardError) as raised:
        install_hook(repository)
    assert "did not overwrite" in str(raised.value)
    assert hook.read_text() == "#!/bin/sh\necho mine\n"


def test_install_refuses_a_folder_that_is_not_a_repository(tmp_path: Path) -> None:
    with pytest.raises(GuardError):
        install_hook(tmp_path)


# --- the baseline -----------------------------------------------------------


def test_an_ignore_without_a_reason_is_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    with pytest.raises(GuardError) as raised:
        add_ignore(repository, "abc123", "   ")
    assert "written reason" in str(raised.value)


def test_a_baseline_entry_without_a_reason_is_refused(tmp_path: Path) -> None:
    document = {"ignores": [{"fingerprint": "abc123", "reason": ""}]}
    with pytest.raises(GuardError) as raised:
        parse_baseline(document)
    assert "no written reason" in str(raised.value)


def test_a_baseline_entry_with_a_missing_reason_key_is_refused() -> None:
    with pytest.raises(GuardError):
        parse_baseline({"ignores": [{"fingerprint": "abc123"}]})


def test_a_baseline_that_is_not_json_is_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    (repository / BASELINE_FILENAME).write_text("{not json")
    with pytest.raises(GuardError):
        load_baseline(repository)


def test_an_ignore_is_written_with_its_reason(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    path = add_ignore(repository, "abc123", "test fixture, not a real key")
    document = json.loads(path.read_text())
    assert document["ignores"][0]["fingerprint"] == "abc123"
    assert document["ignores"][0]["reason"] == "test fixture, not a real key"


def test_a_symlinked_baseline_is_never_read_or_written(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"shipsafe_baseline": 1, "ignores": []}))
    original = outside.read_bytes()
    (repository / BASELINE_FILENAME).symlink_to(outside)

    with pytest.raises(GuardError) as raised:
        load_baseline(repository)
    assert "symbolic link" in str(raised.value)

    with pytest.raises(GuardError):
        add_ignore(repository, "deadbeefdeadbeef", "accepted on purpose")

    assert outside.read_bytes() == original
    assert (repository / BASELINE_FILENAME).is_symlink()


def test_a_symlinked_baseline_stops_the_hook_install(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    (repository / BASELINE_FILENAME).symlink_to(outside)
    with pytest.raises(GuardError) as raised:
        install_hook(repository)
    assert "symbolic link" in str(raised.value)
    assert outside.read_text() == "{}"


def test_a_baseline_write_keeps_the_existing_mode(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    path = add_ignore(repository, "abc123", "test fixture, not a real key")
    path.chmod(0o600)
    add_ignore(repository, "def456", "second fixture, not a real key")
    assert path.stat().st_mode & 0o777 == 0o600
    assert not list(repository.glob(".*shipsafe-tmp"))


def test_hooks_kept_outside_the_repository_are_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    git(repository, "config", "core.hooksPath", str(outside))
    with pytest.raises(GuardError) as raised:
        install_hook(repository)
    assert "outside the repository" in str(raised.value)
    assert not (outside / "pre-push").exists()


# --- reading what git is pushing -------------------------------------------


def test_ref_lines_are_read() -> None:
    updates = parse_ref_updates(f"refs/heads/main {'a' * 40} refs/heads/main {'b' * 40}\n")
    assert len(updates) == 1
    assert updates[0].local_commit == "a" * 40


def test_a_malformed_ref_line_is_refused() -> None:
    with pytest.raises(GuardError):
        parse_ref_updates("refs/heads/main not-a-sha\n")


def test_no_commits_being_pushed_is_allowed(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    result = run_check(repository, ZERO_COMMIT)
    assert result.exit_code == GUARD_ALLOWED


# --- the decision -----------------------------------------------------------


def test_a_new_high_finding_blocks_and_shows_file_line_and_fix(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    commit = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    result = run_check(repository, commit)
    assert result.exit_code == GUARD_BLOCKED_FINDINGS
    text = text_of(result)
    assert "blocked this push" in text
    assert "config.py:1" in text
    assert "Fix:" in text
    assert FAKE_KEY not in text


def test_a_clean_push_is_allowed(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    commit = git(repository, "rev-parse", "HEAD")
    result = run_check(repository, commit)
    if result.exit_code != GUARD_ALLOWED:
        # Without Semgrep the risky-code scanner cannot finish, and an unfinished
        # scan must block rather than pass.
        assert result.exit_code == GUARD_BLOCKED_INCOMPLETE
        assert "did not finish" in text_of(result)
    else:
        assert "no new high or critical finding" in text_of(result)


def test_an_accepted_finding_does_not_block(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    commit = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    blocked = run_check(repository, commit)
    assert blocked.exit_code == GUARD_BLOCKED_FINDINGS
    fingerprint = next(
        line.split("fingerprint: ")[1].strip()
        for line in blocked.lines
        if "fingerprint:" in line
    )
    add_ignore(repository, fingerprint, "documented test fixture")
    allowed = run_check(repository, commit)
    assert allowed.exit_code == GUARD_ALLOWED
    assert "documented test fixture" in text_of(allowed)


def test_a_finding_already_on_the_remote_is_not_new(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    (repository / "notes.txt").write_text("hello\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "add notes")
    head = git(repository, "rev-parse", "HEAD")
    result = run_check(repository, head, remote=base)
    assert result.exit_code == GUARD_ALLOWED
    assert "already on the remote" in text_of(result)


def test_a_secret_removed_in_a_later_commit_still_blocks(tmp_path: Path) -> None:
    """The history keeps it, so the commit that added it is still scanned."""
    repository = make_repository(tmp_path)
    added = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    (repository / "config.py").write_text("AWS_KEY = \"\"\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "remove the key")
    head = git(repository, "rev-parse", "HEAD")
    result = run_check(repository, head)
    assert result.exit_code == GUARD_BLOCKED_FINDINGS
    assert "config.py:1" in text_of(result)


def test_a_failed_scanner_blocks_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = make_repository(tmp_path)
    commit = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    # Point the risky-code scanner at a binary that does not exist.
    monkeypatch.setenv("SEMGREP_BIN", str(tmp_path / "no-semgrep-here"))
    result = run_check(repository, commit)
    assert result.exit_code == GUARD_BLOCKED_INCOMPLETE
    text = text_of(result)
    assert "the scan did not finish" in text
    assert "risky_code" in text
    # The finding is still shown, because a failed scanner must not hide it.
    assert "config.py:1" in text


def test_an_unreadable_push_blocks_rather_than_passing(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    result = run_check(repository, "0" * 39 + "1")
    assert result.exit_code == GUARD_BLOCKED_INCOMPLETE
    assert "could not be read" in text_of(result)


def test_a_malformed_baseline_blocks(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    commit = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    (repository / BASELINE_FILENAME).write_text('{"ignores": [{"fingerprint": "x"}]}')
    result = run_check(repository, commit)
    assert result.exit_code == GUARD_BLOCKED_INCOMPLETE
    assert "no written reason" in text_of(result)


def test_the_block_message_documents_the_bypass_and_the_second_gate(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    commit = commit_file(repository, "config.py", SECRET_FILE, "add a key")
    result = run_check(repository, commit)
    assert "--no-verify" in text_of(result)
    assert "GitHub Action is the second gate" in text_of(result)


# --- the module entry point used by the hook --------------------------------


def test_the_hook_entry_point_refuses_other_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["frobnicate"]) == GUARD_CANNOT_RUN
    assert "usage:" in capsys.readouterr().err


# --- the ``shipsafe guard`` command ---------------------------------------


def test_the_command_installs_the_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repository = make_repository(tmp_path)
    monkeypatch.chdir(repository)
    assert cli_main(["guard", "install"]) == 0
    assert (repository / ".git" / "hooks" / "pre-push").is_file()
    assert "second gate" in capsys.readouterr().out


def test_the_command_refuses_to_overwrite_a_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repository = make_repository(tmp_path)
    monkeypatch.chdir(repository)
    hook = repository / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert cli_main(["guard", "install"]) == EXIT_USAGE
    assert hook.read_text() == "#!/bin/sh\necho mine\n"
    assert "did not overwrite" in capsys.readouterr().err


def test_the_command_refuses_an_ignore_without_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repository = make_repository(tmp_path)
    monkeypatch.chdir(repository)
    assert cli_main(["guard", "ignore", "abc123", "--reason", " "]) == EXIT_USAGE
    assert "written reason" in capsys.readouterr().err
    assert not (repository / BASELINE_FILENAME).exists()
