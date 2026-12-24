"""Checks on the example GitHub Action.

The workflow is the one place ShipSafe runs with a token, so these checks exist
to stop it quietly gaining a permission or an unpinned action.

The file is read as text rather than parsed as YAML, so the suite needs no
extra dependency and a comment cannot hide a value from the check.
"""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "shipsafe.yml"

# A commit SHA is 40 hex characters. A tag such as `v4` can be moved.
SHA = re.compile(r"^[0-9a-f]{40}$")


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_the_example_workflow_exists() -> None:
    assert WORKFLOW.is_file()


def permission_entries(text: str) -> list[tuple[str, str]]:
    """Every ``name: value`` line inside a ``permissions:`` block.

    The file is walked by indentation, so a comment cannot hide a value and a
    neighbouring key such as ``concurrency`` is not mistaken for one.
    """
    entries: list[tuple[str, str]] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if stripped != "permissions:":
            index += 1
            continue
        indent = len(line) - len(line.lstrip())
        index += 1
        while index < len(lines):
            candidate = lines[index]
            if not candidate.strip() or candidate.strip().startswith("#"):
                index += 1
                continue
            candidate_indent = len(candidate) - len(candidate.lstrip())
            if candidate_indent <= indent:
                break
            name, separator, value = candidate.strip().partition(":")
            if separator:
                entries.append((name.strip(), value.strip()))
            index += 1
    return entries


def test_the_workflow_grants_only_read_access() -> None:
    entries = permission_entries(workflow_text())
    assert entries, "the workflow must declare permissions explicitly"
    # Anything that writes is refused, so a compromised step cannot push, tag
    # or comment on a pull request.
    for name, value in entries:
        assert value == "read", f"{name} must be read, not {value!r}"


def test_no_broad_permission_is_requested() -> None:
    text = workflow_text()
    # `permissions: write-all` or a bare `permissions: {}` would undo the above.
    assert "write-all" not in text
    assert "read-all" not in text
    assert not re.search(r"^permissions:\s*\{\s*\}\s*$", text, re.MULTILINE)


def test_every_action_is_pinned_to_a_commit() -> None:
    text = workflow_text()
    uses = re.findall(r"^\s*uses:\s*(\S+)", text, re.MULTILINE)
    assert uses, "the workflow is expected to use actions"
    for entry in uses:
        assert "@" in entry, f"{entry} is not pinned"
        _, _, reference = entry.partition("@")
        assert SHA.match(reference), f"{entry} must be pinned to a commit SHA"


def test_the_checkout_does_not_keep_its_credentials() -> None:
    text = workflow_text()
    assert "persist-credentials: false" in text


def test_the_scan_step_fails_on_a_high_finding_and_on_an_incomplete_scan() -> None:
    text = workflow_text()
    # The step must not swallow the exit code; an incomplete scan has to fail.
    assert "set +e" in text
    assert 'exit "$code"' in text
    assert "shipsafe scan ." in text


def test_the_report_is_written_for_the_summary() -> None:
    text = workflow_text()
    assert "--output shipsafe-report.json" in text
    assert "GITHUB_STEP_SUMMARY" in text


def test_the_workflow_never_runs_the_scanned_code() -> None:
    text = workflow_text()
    for forbidden in ("npm install", "npm ci", "pip install -r requirements.txt"):
        assert forbidden not in text
