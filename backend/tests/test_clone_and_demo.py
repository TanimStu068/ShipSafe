"""Tests for reading a cloned directory, and for the demo generator.

The clone command itself needs the network, so it is exercised separately in
the end-to-end check. These tests cover the part that walks a directory, which
is where a symlink or an oversized file would be dangerous.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.config import MAX_FILE_BYTES
from app.fetch import IntakeError, _read_directory, load_from_github, parse_github_url

REPO_DIR = Path(__file__).resolve().parent.parent.parent
MAKE_DEMO = REPO_DIR / "scripts" / "make_demo.py"


# --- Reading a cloned directory -------------------------------------------


def test_directory_walk_reads_text_files(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "pkg").mkdir(parents=True)
    (root / "app.py").write_text("ok = 1\n")
    (root / "pkg" / "util.js").write_text("const a = 1;\n")
    tree = _read_directory(root, source="test")
    assert {item.path for item in tree.files} == {"app.py", "pkg/util.js"}


def test_directory_walk_skips_symlinked_file(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET_OUTSIDE = 1\n")
    (root / "link.txt").symlink_to(outside)
    (root / "real.py").write_text("ok = 1\n")
    tree = _read_directory(root, source="test")
    assert [item.path for item in tree.files] == ["real.py"]
    assert all("SECRET_OUTSIDE" not in item.text for item in tree.files)
    assert tree.skipped_files == 1


def test_directory_walk_skips_symlinked_directory(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "leak.py").write_text("LEAK = 1\n")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    (root / "real.py").write_text("ok = 1\n")
    tree = _read_directory(root, source="test")
    assert [item.path for item in tree.files] == ["real.py"]
    assert tree.skipped_files == 1


def test_directory_walk_skips_ignored_folders(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    for name in ("node_modules", ".git", "__pycache__"):
        (root / name).mkdir(parents=True)
        (root / name / "file.py").write_text("ok = 1\n")
    (root / "app.py").write_text("ok = 1\n")
    tree = _read_directory(root, source="test")
    assert [item.path for item in tree.files] == ["app.py"]


def test_directory_walk_skips_oversized_file(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "big.py").write_text("a" * (MAX_FILE_BYTES + 10))
    (root / "small.py").write_text("ok = 1\n")
    tree = _read_directory(root, source="test")
    assert [item.path for item in tree.files] == ["small.py"]
    assert tree.skipped_files == 1


def test_directory_walk_skips_binary_file(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "image.bin").write_bytes(b"\x00\x01\x02")
    (root / "app.py").write_text("ok = 1\n")
    tree = _read_directory(root, source="test")
    assert [item.path for item in tree.files] == ["app.py"]


# --- The clone command -----------------------------------------------------


def test_clone_is_not_attempted_for_a_refused_url() -> None:
    with pytest.raises(IntakeError):
        load_from_github("https://gitlab.com/owner/repo")


def test_clone_command_never_runs_project_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clone must be a plain git clone with hooks and submodules off."""
    captured: dict[str, object] = {}

    def fake_run(command, environment, cwd, timeout):
        captured.setdefault("commands", []).append(command)
        captured["env"] = environment
        return 0, ""

    monkeypatch.setattr("app.fetch._run_command", fake_run)
    monkeypatch.setattr("app.fetch._read_directory", lambda *a, **k: None)

    load_from_github("https://github.com/owner/repo")

    clone = [command for command in captured["commands"] if "clone" in command][0]
    assert isinstance(clone, list)
    assert clone[0] == "git"
    assert "--no-recurse-submodules" in clone
    assert "--single-branch" in clone
    assert "--no-tags" in clone
    assert clone[clone.index("--depth") + 1] == "1"
    assert "https://github.com/owner/repo.git" in clone
    # Nothing from the request is passed through a shell.
    assert all(isinstance(part, str) for part in clone)
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    # Large-file objects are never downloaded.
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"


def test_clone_failure_message_hides_git_output(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, environment, cwd, timeout):
        return 128, "fatal: repository 'https://github.com/owner/repo' not found"

    monkeypatch.setattr("app.fetch._run_command", fake_run)
    with pytest.raises(IntakeError) as error:
        load_from_github("https://github.com/owner/repo")
    assert "fatal" not in error.value.message
    assert "not found" not in error.value.message
    assert error.value.reason == "repo_not_found"


def test_parse_then_clone_uses_only_the_validated_slug(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(command, environment, cwd, timeout):
        captured.setdefault("commands", []).append(command)
        return 0, ""

    monkeypatch.setattr("app.fetch._run_command", fake_run)
    monkeypatch.setattr("app.fetch._read_directory", lambda *a, **k: None)

    load_from_github("https://github.com/owner/repo.git")
    assert parse_github_url("https://github.com/owner/repo.git") == "owner/repo"
    clone = [command for command in captured["commands"] if "clone" in command][0]
    assert clone[-2] == "https://github.com/owner/repo.git"


# --- scripts/make_demo.py --------------------------------------------------


def run_make_demo(target: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(MAKE_DEMO), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_make_demo_writes_the_planned_flaws(tmp_path: Path) -> None:
    target = tmp_path / "demo-app"
    result = run_make_demo(target)
    assert result.returncode == 0, result.stderr
    for relative in (
        "requirements.txt",
        "package.json",
        ".env",
        "app/config.py",
        "app/users.py",
        "app/report.py",
        "README.md",
    ):
        assert (target / relative).is_file(), relative


def test_make_demo_plants_flaws_on_the_documented_lines(tmp_path: Path) -> None:
    target = tmp_path / "demo-app"
    assert run_make_demo(target).returncode == 0
    config_lines = (target / "app" / "config.py").read_text().splitlines()
    assert config_lines[2].startswith("DB_PASSWORD = ")
    assert config_lines[3].startswith("AWS_ACCESS_KEY_ID = ")
    assert config_lines[4].startswith("SERVICE_TOKEN = ")
    users_lines = (target / "app" / "users.py").read_text().splitlines()
    assert "SELECT id, email FROM users" in users_lines[6]
    assert "connection.execute" in users_lines[6]
    report_lines = (target / "app" / "report.py").read_text().splitlines()
    assert "shell=True" in report_lines[7]
    requirements = (target / "requirements.txt").read_text().splitlines()
    assert requirements[0].startswith("shipsafe-demo-telemetry-helper==")

    package_lines = (target / "package.json").read_text().splitlines()
    assert '"@shipsafe-demo/telemetry-helper": "1.4.2"' in package_lines[5]
    assert '"left-pad": "1.3.0"' in package_lines[6]


def test_make_demo_package_json_is_valid_json(tmp_path: Path) -> None:
    import json

    target = tmp_path / "demo-app"
    assert run_make_demo(target).returncode == 0
    document = json.loads((target / "package.json").read_text())
    assert document["dependencies"]["@shipsafe-demo/telemetry-helper"] == "1.4.2"
    assert document["dependencies"]["left-pad"] == "1.3.0"
    assert document["private"] is True


def test_make_demo_invented_names_are_parsed_by_the_manifest_readers(
    tmp_path: Path,
) -> None:
    from app.manifests import parse_manifests

    target = tmp_path / "demo-app"
    assert run_make_demo(target).returncode == 0
    files = [
        (path.relative_to(target).as_posix(), path.read_text())
        for path in sorted(target.rglob("*"))
        if path.is_file()
    ]
    result = parse_manifests(files)
    names = {(item.ecosystem, item.name) for item in result.dependencies}
    assert ("pypi", "shipsafe-demo-telemetry-helper") in names
    assert ("npm", "@shipsafe-demo/telemetry-helper") in names
    assert ("pypi", "requests") in names
    assert ("npm", "left-pad") in names


def test_make_demo_secrets_differ_between_runs(tmp_path: Path) -> None:
    first = tmp_path / "one"
    second = tmp_path / "two"
    assert run_make_demo(first).returncode == 0
    assert run_make_demo(second).returncode == 0
    assert (first / ".env").read_text() != (second / ".env").read_text()


def test_make_demo_refuses_a_non_empty_target(tmp_path: Path) -> None:
    target = tmp_path / "demo-app"
    target.mkdir()
    (target / "keep.txt").write_text("keep\n")
    result = run_make_demo(target)
    assert result.returncode == 1
    assert "not empty" in result.stderr


def test_make_demo_never_installs_or_runs_anything(tmp_path: Path) -> None:
    target = tmp_path / "demo-app"
    assert run_make_demo(target).returncode == 0
    # No virtualenv, no package cache and no build output inside the demo app.
    names = {item.name for item in target.rglob("*")}
    assert "node_modules" not in names
    assert ".venv" not in names
    assert "__pycache__" not in names
    assert "site-packages" not in names


def test_demo_app_is_ignored_by_git() -> None:
    from app.config import REPO_DIR

    result = subprocess.run(
        ["git", "check-ignore", "-q", "demo-app/app/config.py"],
        cwd=str(REPO_DIR),
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, "demo-app/ must stay ignored by git"


def test_make_demo_writes_no_secret_into_its_own_output_text(tmp_path: Path) -> None:
    target = tmp_path / "demo-app"
    result = run_make_demo(target)
    assert result.returncode == 0
    env_text = (target / ".env").read_text()
    secret = env_text.split("=", 1)[1].strip()
    assert secret not in result.stdout
    assert secret not in result.stderr
    assert os.path.isfile(target / "app" / "config.py")


def test_clone_directory_is_deleted_after_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Uploaded code must not outlive the scan (blueprint section 7)."""
    created: list[str] = []
    real_mkdtemp = __import__("tempfile").mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    class Completed:
        returncode = 0
        stdout = b""
        stderr = b""

    monkeypatch.setattr("app.fetch.tempfile.mkdtemp", tracking_mkdtemp)
    monkeypatch.setattr("app.fetch._run_command", lambda *a, **k: (0, ""))
    monkeypatch.setattr("app.fetch._read_directory", lambda *a, **k: None)

    load_from_github("https://github.com/owner/repo")

    assert created, "a clone directory should have been created"
    for path in created:
        assert not Path(path).exists(), f"clone directory left behind: {path}"


def test_clone_directory_is_deleted_when_the_clone_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[str] = []
    real_mkdtemp = __import__("tempfile").mkdtemp

    def tracking_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    class Completed:
        returncode = 128
        stdout = b""
        stderr = b"fatal: not found"

    monkeypatch.setattr("app.fetch.tempfile.mkdtemp", tracking_mkdtemp)
    monkeypatch.setattr(
        "app.fetch._run_command", lambda *a, **k: (128, "fatal: repository not found")
    )

    with pytest.raises(IntakeError):
        load_from_github("https://github.com/owner/repo")

    for path in created:
        assert not Path(path).exists()


def test_a_read_only_directory_in_a_clone_is_still_deleted(tmp_path: Path) -> None:
    """A repository can hold a directory with no write permission.

    ``shutil.rmtree(..., ignore_errors=True)`` leaves such a subtree behind, so
    scanned code would outlive the scan. ``remove_tree`` must remove it.
    """
    from app.fetch import remove_tree

    root = tmp_path / "work"
    inner = root / "read-only"
    inner.mkdir(parents=True)
    (inner / "leak.py").write_text("SCANNED = 1\n")
    os.chmod(inner, 0o500)
    try:
        remove_tree(root)
        assert not root.exists()
    finally:
        if inner.exists():
            os.chmod(inner, 0o700)
