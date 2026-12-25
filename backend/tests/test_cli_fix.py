"""Tests for the ``shipsafe fix`` and ``shipsafe undo`` commands.

The commands are driven through ``main`` on a disposable folder, with recorded
registry responses so nothing reaches the network and nothing is executed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.apply import STATE_DIR, read_snapshot
from app.cli import EXIT_USAGE, main
from app.fixes import _unified_diff

OLD = (
    "import subprocess\n\n\ndef export(filename):\n"
    '    return subprocess.check_output("tar " + filename, shell=True)\n'
)
NEW = (
    "import subprocess\n\n\ndef export(filename):\n"
    '    return subprocess.check_output(["tar", filename])\n'
)
PATCH = _unified_diff("app/report.py", OLD, NEW)


@pytest.fixture()
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "report.py").write_text(OLD, encoding="utf-8")
    (tmp_path / "change.patch").write_text(PATCH, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("app.cli.run_scanners", _offline_scanners)
    return tmp_path


def _offline_scanners(tree, npm=None, pypi=None, osv=None):
    from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
    from app.scan import run_scanners
    from registries_support import RecordingTransport, not_found_route

    routes = not_found_route()
    routes["api.osv.dev"] = (200, {"results": []})
    transport = RecordingTransport(routes)
    return run_scanners(
        tree,
        npm=NpmRegistry(transport=transport, cache=TimedCache()),
        pypi=PyPiRegistry(transport=transport, cache=TimedCache()),
        osv=OsvClient(transport=transport, cache=TimedCache()),
    )


def test_a_scan_records_what_it_read(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", "."])
    capsys.readouterr()
    assert read_snapshot(project) is not None


def test_fix_applies_the_patch_and_backs_the_file_up(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["scan", "."])
    capsys.readouterr()

    main(["fix", "change.patch"])
    out = capsys.readouterr().out
    assert (project / "app" / "report.py").read_text(encoding="utf-8") == NEW
    assert "backup" in out
    assert "shipsafe undo" in out
    backups = list((project / STATE_DIR / "backups").iterdir())
    assert len(backups) == 1
    assert (backups[0] / "app" / "report.py").read_text(encoding="utf-8") == OLD


def test_fix_refuses_a_file_that_changed_since_the_scan(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["scan", "."])
    capsys.readouterr()
    (project / "app" / "report.py").write_text(OLD.replace("tar ", "zip "), encoding="utf-8")

    assert main(["fix", "change.patch"]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert "has changed since the scan" in captured.err
    assert "zip " in (project / "app" / "report.py").read_text(encoding="utf-8")


def test_fix_refuses_a_patch_file_that_is_not_there(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["fix", "missing.patch"]) == EXIT_USAGE
    assert "could not read" in capsys.readouterr().err


def test_fix_rescans_and_reports_afterwards(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["scan", "."])
    capsys.readouterr()
    main(["fix", "change.patch"])
    out = capsys.readouterr().out
    # The finding was the shell call, so the rescan must no longer report it.
    assert "python-subprocess-shell-true" not in out
    assert "Do not ship" not in out


def test_undo_puts_the_file_back(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", "."])
    capsys.readouterr()
    main(["fix", "change.patch"])
    capsys.readouterr()

    main(["undo"])
    out = capsys.readouterr().out
    assert (project / "app" / "report.py").read_text(encoding="utf-8") == OLD
    assert "restored app/report.py" in out
    assert "python-subprocess-shell-true" in out


def test_undo_with_nothing_to_undo_is_a_usage_error(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["undo"]) == EXIT_USAGE
    assert "nothing to undo" in capsys.readouterr().err


def test_the_state_folder_is_never_scanned_again(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A backup is a copy of code ShipSafe already read, so it must not be scanned."""
    from app.fetch import load_from_folder

    main(["scan", "."])
    capsys.readouterr()
    main(["fix", "change.patch"])
    capsys.readouterr()

    paths = {item.path for item in load_from_folder(project).files}
    assert "app/report.py" in paths
    assert not any(path.startswith(STATE_DIR) for path in paths)
