"""Tests for applying a ShipSafe patch to a local folder, and undoing it.

Every test works on a disposable folder made by ``tmp_path``. Nothing is
executed, no real project is touched, and the registry clients are recorded so
nothing reaches the network.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from app.apply import (
    ApplyError,
    STATE_DIR,
    apply_patch,
    apply_patches_to_text,
    apply_to_text,
    digest,
    parse_patch,
    read_snapshot,
    undo,
    write_snapshot,
)
from app.fixes import _unified_diff
from app.fetch import SourceFile, SourceTree

OLD = 'import subprocess\n\n\ndef export(filename):\n    return subprocess.check_output("tar " + filename, shell=True)\n'
NEW = (
    "import subprocess\n\n\ndef export(filename):\n"
    '    return subprocess.check_output(["tar", filename])\n'
)
PATCH = _unified_diff("app/report.py", OLD, NEW)


def project(tmp_path: Path, text: str = OLD) -> Path:
    root = tmp_path / "project"
    (root / "app").mkdir(parents=True)
    (root / "app" / "report.py").write_text(text, encoding="utf-8")
    return root


def scan(root: Path, text: str = OLD) -> None:
    tree = SourceTree(source="folder:x", files=[SourceFile(path="app/report.py", text=text)])
    write_snapshot(root, tree)


# --- the patch itself -------------------------------------------------------


def test_a_shipsafe_patch_parses_into_one_file_and_one_hunk() -> None:
    parsed = parse_patch(PATCH)
    assert parsed.path == "app/report.py"
    assert len(parsed.hunks) == 1


def test_the_patch_applies_to_the_text_it_was_written_for() -> None:
    assert apply_to_text(OLD, parse_patch(PATCH)) == NEW


def test_a_patch_against_changed_context_is_refused() -> None:
    changed = OLD.replace("tar ", "zip ")
    with pytest.raises(ApplyError, match="changed since this patch"):
        apply_to_text(changed, parse_patch(PATCH))


def test_a_patch_naming_two_files_is_refused() -> None:
    two = PATCH + PATCH.replace("app/report.py", "app/other.py")
    with pytest.raises(ApplyError):
        parse_patch(two)


def test_a_patch_with_no_hunk_is_refused() -> None:
    with pytest.raises(ApplyError, match="no change"):
        parse_patch("--- a/app/report.py\n+++ b/app/report.py\n")


def test_an_oversized_patch_is_refused() -> None:
    with pytest.raises(ApplyError, match="too large"):
        parse_patch("x" * 1_000_001)


# --- two patches for one file ----------------------------------------------


def test_two_patches_for_different_lines_of_one_file_are_both_applied() -> None:
    """Each fix was proven against the unchanged file, so both must land."""
    text = "one = 1\ntwo = 2\nthree = 3\nfour = 4\n"
    first = _unified_diff("app/x.py", text, text.replace("one = 1", "one = 11"))
    second = _unified_diff("app/x.py", text, text.replace("four = 4", "four = 44"))

    result = apply_patches_to_text(text, [parse_patch(first), parse_patch(second)])

    assert result == "one = 11\ntwo = 2\nthree = 3\nfour = 44\n"


def test_the_order_the_two_patches_arrive_in_does_not_matter() -> None:
    text = "one = 1\ntwo = 2\nthree = 3\nfour = 4\n"
    first = _unified_diff("app/x.py", text, text.replace("one = 1", "one = 11"))
    second = _unified_diff("app/x.py", text, text.replace("four = 4", "four = 44"))

    forwards = apply_patches_to_text(text, [parse_patch(first), parse_patch(second)])
    backwards = apply_patches_to_text(text, [parse_patch(second), parse_patch(first)])

    assert forwards == backwards


def test_two_patches_that_change_the_same_lines_are_refused() -> None:
    text = "one = 1\ntwo = 2\nthree = 3\nfour = 4\n"
    first = _unified_diff("app/x.py", text, text.replace("two = 2", "two = 22"))
    second = _unified_diff("app/x.py", text, text.replace("two = 2", "two = 222"))

    with pytest.raises(ApplyError, match="same lines"):
        apply_patches_to_text(text, [parse_patch(first), parse_patch(second)])


def test_a_hunk_that_changes_two_separate_lines_keeps_the_line_between_them() -> None:
    """A context line inside one hunk is part of the region it replaces."""
    text = "one = 1\ntwo = 2\nthree = 3\nfour = 4\nfive = 5\n"
    changed = "one = 11\ntwo = 2\nthree = 33\nfour = 4\nfive = 5\n"
    diff = _unified_diff("app/x.py", text, changed)

    assert apply_patches_to_text(text, [parse_patch(diff)]) == changed


def test_no_patches_leaves_the_text_exactly_as_it_was() -> None:
    assert apply_patches_to_text(OLD, []) == OLD


# --- the snapshot -----------------------------------------------------------


def test_a_digest_is_stable_and_distinguishes_content() -> None:
    assert digest("a") == digest("a")
    assert digest("a") != digest("b")


def test_the_snapshot_round_trips(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    assert read_snapshot(root) == {"app/report.py": digest(OLD)}


def test_a_folder_that_was_never_scanned_has_no_snapshot(tmp_path: Path) -> None:
    assert read_snapshot(project(tmp_path)) is None


# --- applying ---------------------------------------------------------------


def test_apply_backs_the_file_up_and_changes_it(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    result = apply_patch(root, PATCH)
    assert result.files == ["app/report.py"]
    assert (root / "app" / "report.py").read_text(encoding="utf-8") == NEW
    backup = root / STATE_DIR / "backups" / result.backup_id / "app" / "report.py"
    assert backup.read_text(encoding="utf-8") == OLD


def test_apply_refuses_a_file_that_changed_since_the_scan(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    (root / "app" / "report.py").write_text(OLD.replace("tar ", "zip "), encoding="utf-8")
    with pytest.raises(ApplyError, match="has changed since the scan"):
        apply_patch(root, PATCH)
    assert "zip " in (root / "app" / "report.py").read_text(encoding="utf-8")


def test_apply_refuses_a_folder_with_no_scan_on_record(tmp_path: Path) -> None:
    root = project(tmp_path)
    with pytest.raises(ApplyError, match="no scan on record"):
        apply_patch(root, PATCH)
    assert (root / "app" / "report.py").read_text(encoding="utf-8") == OLD


def test_apply_refuses_a_path_outside_the_folder(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    escape = _unified_diff("../outside.py", "a\n", "b\n")
    with pytest.raises(ApplyError, match="outside the folder"):
        apply_patch(root, escape)


def test_apply_refuses_a_symbolic_link(tmp_path: Path) -> None:
    root = project(tmp_path)
    target = root / "app" / "linked.py"
    target.symlink_to(root / "app" / "report.py")
    scan(root)
    link_patch = _unified_diff("app/linked.py", OLD, NEW)
    with pytest.raises(ApplyError, match="symbolic link"):
        apply_patch(root, link_patch)


def test_apply_refuses_a_file_that_is_not_in_the_folder(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    with pytest.raises(ApplyError, match="not in this folder"):
        apply_patch(root, _unified_diff("app/other.py", OLD, NEW))


def test_apply_leaves_no_temporary_file_behind(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    apply_patch(root, PATCH)
    assert not (root / "app" / "report.py.shipsafe-tmp").exists()


# --- undo -------------------------------------------------------------------


def test_undo_restores_the_file_and_its_backup_is_removed(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    result = apply_patch(root, PATCH)
    undone = undo(root)
    assert undone.files == ["app/report.py"]
    assert (root / "app" / "report.py").read_text(encoding="utf-8") == OLD
    assert not (root / STATE_DIR / "backups" / result.backup_id).exists()


def test_undo_restores_the_most_recent_change(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    apply_patch(root, PATCH)
    second = _unified_diff("app/report.py", NEW, NEW.replace("tar", "zip"))
    (root / STATE_DIR / "last-scan.json").write_text(
        json.dumps({"files": {"app/report.py": digest(NEW)}}), encoding="utf-8"
    )
    apply_patch(root, second)
    undo(root)
    assert (root / "app" / "report.py").read_text(encoding="utf-8") == NEW


def test_undo_with_nothing_to_undo_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ApplyError, match="nothing to undo"):
        undo(project(tmp_path))


def test_apply_leaves_no_temporary_file_in_the_folder(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    apply_patch(root, PATCH)
    assert not any(item.name.endswith(".shipsafe-tmp") for item in (root / "app").iterdir())


def test_apply_keeps_the_mode_of_the_file_it_replaces(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    target = root / "app" / "report.py"
    target.chmod(0o640)
    apply_patch(root, PATCH)
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


def test_apply_does_not_write_through_a_planted_temporary_symlink(tmp_path: Path) -> None:
    """A link planted beside the target must never receive the patched text."""
    root = project(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("do not lose me\n", encoding="utf-8")
    (root / "app" / "report.py.shipsafe-tmp").symlink_to(outside)
    scan(root)

    apply_patch(root, PATCH)

    assert (root / "app" / "report.py").read_text(encoding="utf-8") == NEW
    assert not (root / "app" / "report.py").is_symlink()
    assert outside.read_text(encoding="utf-8") == "do not lose me\n"


def test_undo_does_not_write_through_a_planted_symlink(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    apply_patch(root, PATCH)
    outside = tmp_path / "outside.txt"
    outside.write_text("do not lose me\n", encoding="utf-8")
    (root / "app" / "report.py").unlink()
    (root / "app" / "report.py").symlink_to(outside)

    with pytest.raises(ApplyError):
        undo(root)

    assert outside.read_text(encoding="utf-8") == "do not lose me\n"


def test_a_state_folder_that_is_a_symbolic_link_is_never_written_through(
    tmp_path: Path,
) -> None:
    """A `.shipsafe` link must not make scan, fix or undo write outside the folder."""
    root = project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "notes.txt").write_text("do not lose me\n", encoding="utf-8")
    (root / STATE_DIR).symlink_to(outside)
    tree = SourceTree(
        source="folder:x", files=[SourceFile(path="app/report.py", text=OLD)]
    )

    with pytest.raises(OSError):
        write_snapshot(root, tree)
    with pytest.raises(ApplyError, match="symbolic link"):
        apply_patch(root, PATCH)
    with pytest.raises(ApplyError, match="symbolic link"):
        undo(root)

    assert sorted(item.name for item in outside.iterdir()) == ["notes.txt"]
    assert (root / "app" / "report.py").read_text(encoding="utf-8") == OLD


def test_a_scan_record_that_is_a_symbolic_link_is_not_read(tmp_path: Path) -> None:
    root = project(tmp_path)
    scan(root)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"files": {"app/report.py": digest(OLD)}}), encoding="utf-8")
    record = root / STATE_DIR / "last-scan.json"
    record.unlink()
    record.symlink_to(outside)

    assert read_snapshot(root) is None
    with pytest.raises(ApplyError, match="no scan on record"):
        apply_patch(root, PATCH)
