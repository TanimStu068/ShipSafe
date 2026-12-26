"""Rescan a project with every fix that already passed its rescan applied.

A reader scans their code, presses "Fix with AI" on some findings, and then
wants to see what is left. The stored scan is never rewritten by a fix, so the
old report still shows the old findings. This module builds the tree the reader
should be scanned against: the copy ShipSafe still holds, with every proven
diff applied to it.

Nothing here fetches, runs or installs anything. It only puts text changes that
ShipSafe already proved onto the copy it already holds, and hands the result
back to be scanned by the same four scanners as any other scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .apply import ApplyError, apply_patches_to_text, parse_patch
from .fetch import SourceFile, SourceTree


class RescanUnavailable(Exception):
    """A rescan with fixes cannot be built, with a message safe to show."""


@dataclass(frozen=True)
class RescanPlan:
    """The tree to scan again, and what was applied to it."""

    tree: SourceTree
    fixed_files: list[str] = field(default_factory=list)


def _file_text(tree: SourceTree, path: str) -> str:
    for item in tree.files:
        if item.path == path:
            return item.text
    raise RescanUnavailable(
        "A file ShipSafe fixed is not in the copy of the code it now holds, "
        "so the project cannot be scanned again with fixes. Scan it again."
    )


def plan_rescan(tree: SourceTree, diffs: dict[str, list[str]]) -> RescanPlan:
    """Return the held tree with every proven fix applied.

    ``diffs`` maps a project-relative path to the diffs that passed their
    rescan for it. Two fixes that change the same lines cannot both be true of
    one file, so that is a refusal rather than a silent choice between them.
    """
    changes: dict[str, str] = {}
    for path, patches in sorted(diffs.items()):
        if not patches:
            continue
        original = _file_text(tree, path)
        try:
            changes[path] = apply_patches_to_text(
                original, [parse_patch(patch) for patch in patches]
            )
        except ApplyError as error:
            raise RescanUnavailable(
                "Two proven fixes for this project change the same lines, so "
                "ShipSafe cannot put them in one copy of it. Scan it again."
            ) from error

    return RescanPlan(
        tree=SourceTree(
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
        ),
        fixed_files=sorted(changes),
    )


__all__ = ["RescanPlan", "RescanUnavailable", "plan_rescan"]
