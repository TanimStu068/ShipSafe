"""Tests for the optional deep scan of git history for deleted secrets.

Every test builds a real git repository in a temporary directory and runs the
history scan's own code path over it. Nothing from a repository is executed.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from app.cli import EXIT_HIGH_FINDINGS, EXIT_INCOMPLETE, EXIT_NO_HIGH_FINDINGS, main
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from app.scan import run_scanners
from registries_support import RecordingTransport, not_found_route
from app.history import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_COMMITS,
    DEFAULT_MAX_SECONDS,
    ROTATE_ADVICE,
    HistoryError,
    scan_history,
)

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


def make_repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repo"
    repository.mkdir()
    git(repository, "init", "--initial-branch=main")
    (repository / "main.py").write_text(CLEAN_FILE)
    git(repository, "add", ".")
    git(repository, "commit", "-m", "first commit")
    return repository


def commit(repository: Path, name: str, text: str, message: str) -> str:
    (repository / name).write_text(text)
    git(repository, "add", ".")
    git(repository, "commit", "-m", message)
    return git(repository, "rev-parse", "HEAD")


def repository_with_a_deleted_secret(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose history holds a key that today's files no longer do."""
    repository = make_repository(tmp_path)
    commit(repository, "config.py", SECRET_FILE, "add config")
    deleted_from = git(repository, "rev-parse", "HEAD")
    (repository / "config.py").write_text("AWS_KEY = \"\"\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "remove the key")
    return repository, deleted_from


# --- what the scan reports --------------------------------------------------


def test_a_secret_deleted_from_the_current_files_is_reported(tmp_path: Path) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    scan = scan_history(repository)

    assert scan.complete
    assert scan.commits_scanned == 3
    assert len(scan.findings) == 1
    finding = scan.findings[0]
    assert finding.file == "config.py"
    assert finding.line == 1
    assert finding.rule == "aws-access-key-id"
    assert len(finding.commit) == 40
    assert finding.committed_at


def test_the_reported_snippet_is_masked_and_never_holds_the_value(
    tmp_path: Path,
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    scan = scan_history(repository)

    document = json.dumps(scan.as_dict())
    assert FAKE_KEY not in document
    assert "[REDACTED]" in scan.findings[0].masked_snippet


def test_every_finding_tells_the_reader_to_change_the_key_at_the_provider(
    tmp_path: Path,
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    scan = scan_history(repository)

    assert scan.findings[0].advice == ROTATE_ADVICE
    assert "provider" in scan.findings[0].advice


def test_the_commit_that_introduced_the_secret_is_the_one_reported(
    tmp_path: Path,
) -> None:
    repository, introduced = repository_with_a_deleted_secret(tmp_path)
    scan = scan_history(repository)

    assert scan.findings[0].commit == introduced


def test_a_secret_still_in_the_current_files_is_not_a_history_finding(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    commit(repository, "config.py", SECRET_FILE, "add config")
    scan = scan_history(repository)

    assert scan.complete
    assert scan.findings == []


def test_one_secret_is_reported_once_even_across_several_commits(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    commit(repository, "config.py", SECRET_FILE, "add config")
    commit(repository, "other.py", SECRET_FILE, "copy it elsewhere")
    (repository / "config.py").unlink()
    (repository / "other.py").unlink()
    git(repository, "add", "-A")
    git(repository, "commit", "-m", "remove both")

    scan = scan_history(repository)

    assert len(scan.findings) == 1


def test_a_repository_with_no_secret_in_its_history_reports_nothing(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    commit(repository, "other.py", "x = 1\n", "another clean commit")

    scan = scan_history(repository)

    assert scan.complete
    assert scan.findings == []
    assert scan.commits_scanned == 2


def test_an_empty_repository_is_a_complete_result(tmp_path: Path) -> None:
    repository = tmp_path / "empty"
    repository.mkdir()
    git(repository, "init", "--initial-branch=main")

    scan = scan_history(repository)

    assert scan.complete
    assert scan.commits_scanned == 0
    assert scan.findings == []


def test_the_scan_never_executes_anything_from_the_repository(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    marker = tmp_path / "was-run"
    commit(
        repository,
        "setup.py",
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('x')\n",
        "add a setup script",
    )

    scan_history(repository)

    assert not marker.exists()


def test_the_working_files_are_not_changed_by_the_scan(tmp_path: Path) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    before = {item.name: item.read_bytes() for item in repository.iterdir() if item.is_file()}

    scan_history(repository)

    after = {item.name: item.read_bytes() for item in repository.iterdir() if item.is_file()}
    assert after == before


# --- limits -----------------------------------------------------------------


def test_the_commit_limit_cuts_the_history_off_and_reports_it_incomplete(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    commit(repository, "config.py", SECRET_FILE, "add config")
    (repository / "config.py").write_text("AWS_KEY = \"\"\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "remove the key")

    scan = scan_history(repository, max_commits=1)

    assert not scan.complete
    assert scan.commits_scanned == 1
    assert any("cut off" in note for note in scan.notes)


def test_a_cut_off_history_is_never_reported_as_complete(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    for index in range(4):
        commit(repository, f"file{index}.py", f"x = {index}\n", f"commit {index}")

    scan = scan_history(repository, max_commits=2)

    assert scan.complete is False
    assert scan.commits_scanned == 2


def test_the_size_limit_stops_the_walk_and_reports_it_incomplete(
    tmp_path: Path,
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)

    scan = scan_history(repository, max_bytes=1)

    assert not scan.complete
    assert scan.commits_scanned == 0
    assert any("byte limit" in note for note in scan.notes)


def test_the_time_limit_stops_the_walk_and_reports_it_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    clock = iter([0.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr("app.history.time.monotonic", lambda: next(clock))

    scan = scan_history(repository, max_seconds=5)

    assert not scan.complete
    assert any("second limit" in note for note in scan.notes)


def test_the_limits_are_reported_with_the_result(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)

    scan = scan_history(repository, max_commits=7, max_bytes=1234, max_seconds=9.5)

    assert scan.limits["max_commits"] == 7
    assert scan.limits["max_bytes"] == 1234
    assert scan.limits["max_seconds"] == 9.5


def test_a_commit_limit_below_one_is_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    with pytest.raises(HistoryError):
        scan_history(repository, max_commits=0)


def test_a_size_limit_below_one_is_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    with pytest.raises(HistoryError):
        scan_history(repository, max_bytes=0)


def test_a_time_limit_of_zero_is_refused(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    with pytest.raises(HistoryError):
        scan_history(repository, max_seconds=0)


def test_the_defaults_are_bounded() -> None:
    assert DEFAULT_MAX_COMMITS > 0
    assert DEFAULT_MAX_BYTES > 0
    assert DEFAULT_MAX_SECONDS > 0


# --- refusals ---------------------------------------------------------------


def test_a_folder_that_is_not_a_repository_is_incomplete(tmp_path: Path) -> None:
    folder = tmp_path / "plain"
    folder.mkdir()
    (folder / "main.py").write_text(CLEAN_FILE)

    scan = scan_history(folder)

    assert not scan.complete
    assert scan.findings == []
    assert any("git repository" in note for note in scan.notes)


def test_a_path_that_is_not_a_folder_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "file.py"
    target.write_text(CLEAN_FILE)

    with pytest.raises(HistoryError):
        scan_history(target)


# --- the command ------------------------------------------------------------


def _offline_run_scanners(tree, npm=None, pypi=None, osv=None):
    """``run_scanners`` with recorded registries, so a test never hits the network."""
    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return run_scanners(
        tree,
        npm=NpmRegistry(transport=transport, cache=TimedCache()),
        pypi=PyPiRegistry(transport=transport, cache=TimedCache()),
        osv=OsvClient(transport=transport, cache=TimedCache()),
    )


def _run_scan(
    repository: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    *extra: str,
) -> tuple[dict, int]:
    monkeypatch.setattr("app.cli.run_scanners", _offline_run_scanners)
    code = main(["scan", str(repository), *extra])
    captured = capsys.readouterr()
    return json.loads(captured.out), code


def test_the_history_scan_is_off_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    report, _ = _run_scan(repository, capsys, monkeypatch)

    assert "history" not in report


def test_the_flag_adds_the_history_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    report, code = _run_scan(repository, capsys, monkeypatch, "--history")

    assert report["history"]["scanned"] is True
    assert report["history"]["complete"] is True
    assert len(report["history"]["findings"]) == 1
    assert report["history"]["findings"][0]["commit_short"]
    assert code == EXIT_HIGH_FINDINGS


def test_a_history_secret_never_appears_in_the_command_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    report, _ = _run_scan(repository, capsys, monkeypatch, "--history")
    captured = capsys.readouterr()

    assert FAKE_KEY not in json.dumps(report)
    assert FAKE_KEY not in captured.err


def test_a_history_finding_makes_the_command_report_do_not_ship(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = repository_with_a_deleted_secret(tmp_path)
    report, _ = _run_scan(repository, capsys, monkeypatch, "--history")

    assert report["verdict"] == "Do not ship"


def test_a_cut_off_history_makes_the_command_incomplete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = make_repository(tmp_path)
    commit(repository, "config.py", SECRET_FILE, "add config")
    (repository / "config.py").write_text("AWS_KEY = \"\"\n")
    git(repository, "add", ".")
    git(repository, "commit", "-m", "remove the key")

    report, code = _run_scan(
        repository, capsys, monkeypatch, "--history", "--history-max-commits", "1"
    )

    assert report["history"]["complete"] is False
    assert code in (EXIT_INCOMPLETE, EXIT_HIGH_FINDINGS)


def test_the_command_flags_set_the_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = make_repository(tmp_path)
    report, _ = _run_scan(
        repository,
        capsys,
        monkeypatch,
        "--history",
        "--history-max-commits",
        "3",
        "--history-max-bytes",
        "4096",
        "--history-max-seconds",
        "12",
    )

    limits = report["history"]["limits"]
    assert limits["max_commits"] == 3
    assert limits["max_bytes"] == 4096
    assert limits["max_seconds"] == 12


def test_a_clean_repository_with_history_stays_at_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = make_repository(tmp_path)
    report, code = _run_scan(repository, capsys, monkeypatch, "--history")

    assert report["history"]["findings"] == []
    assert code in (EXIT_NO_HIGH_FINDINGS, EXIT_INCOMPLETE)
