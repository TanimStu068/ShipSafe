"""One self-contained HTML report for a finished scan.

The file holds its own stylesheet, so it opens from disk with no network, no
script and no external asset. Every value that came from a scan - a path, a
rule name, a note, a masked snippet - is escaped before it is written, so
scanned text is shown as text and can never become markup.

The report states the date it was made, the checks that ran, the checks that
did not run, and the limits of what ShipSafe looked at, so a reader cannot read
a green verdict as a complete review.
"""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from .config import VERSION

SCANNER_LABELS = {
    "secrets": "Secrets",
    "packages": "Packages",
    "vulnerabilities": "Known vulnerabilities",
    "risky_code": "Risky code",
}

STATE_LABELS = {
    "ok": "Finished",
    "failed": "Did not finish",
    "not_run": "Not run",
}

LIMITATIONS = (
    "ShipSafe runs four scanners over the current files. It is not a complete review of the code.",
    "Scanned code is never executed and its packages are never installed, so runtime behaviour is not tested.",
    "Advisories are looked up only for dependencies pinned to an exact version; a version range is not resolved.",
    "The risky-code check uses ShipSafe's own rules for Python, JavaScript and TypeScript. It is not cross-file analysis.",
    "Git history is scanned only when the scan was run with --history.",
    "A verdict of “No known issues found” means only that these checks reported nothing.",
)

STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem 1rem; font: 16px/1.55 system-ui, sans-serif;
  background: #0f1420; color: #e8edf7; }
main { max-width: 60rem; margin: 0 auto; }
h1 { font-size: 1.6rem; margin: 0 0 .25rem; }
h2 { font-size: 1.15rem; margin: 2rem 0 .5rem; }
p { margin: .4rem 0; }
.meta { color: #9fb0cc; font-size: .9rem; }
.verdict { display: inline-block; margin: 1rem 0; padding: .5rem .9rem;
  border-radius: .5rem; font-weight: 700; border: 1px solid currentColor; }
.verdict[data-kind="block"] { color: #ff8f8f; }
.verdict[data-kind="review"] { color: #ffd479; }
.verdict[data-kind="none"] { color: #8fe3b0; }
.verdict[data-kind="incomplete"] { color: #c3ccdd; }
ul { margin: .4rem 0; padding-left: 1.2rem; }
li { margin: .2rem 0; }
table { width: 100%; border-collapse: collapse; margin-top: .5rem; }
th, td { text-align: left; vertical-align: top; padding: .5rem .6rem;
  border-bottom: 1px solid #2a3348; }
th { color: #9fb0cc; font-weight: 600; font-size: .85rem; text-transform: uppercase; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }
pre { margin: 0; white-space: pre-wrap; word-break: break-word; }
.severity { font-weight: 700; }
.severity[data-severity="critical"] { color: #ff8f8f; }
.severity[data-severity="high"] { color: #ffb38a; }
.severity[data-severity="medium"] { color: #ffd479; }
.severity[data-severity="low"] { color: #9fb0cc; }
footer { margin-top: 2.5rem; color: #9fb0cc; font-size: .85rem; }
"""


def verdict_kind(verdict: str) -> str:
    """A stable CSS hook for one of the four verdicts."""
    if verdict == "Do not ship":
        return "block"
    if verdict == "Review before shipping":
        return "review"
    if verdict == "No known issues found":
        return "none"
    return "incomplete"


def _state_name(state: Any) -> str:
    """The plain name of a scanner state, whether it arrived as an enum or text."""
    return str(getattr(state, "value", state))


def checks_run(report: Mapping[str, Any]) -> list[str]:
    """The scanners that finished, as ShipSafe's own labels."""
    states = report.get("scanner_states") or {}
    return [
        SCANNER_LABELS.get(name, name)
        for name, state in states.items()
        if _state_name(state) == "ok"
    ]


def checks_skipped(report: Mapping[str, Any]) -> list[str]:
    """Everything that was not checked, with the reason ShipSafe can state."""
    states = report.get("scanner_states") or {}
    skipped = [
        f"{SCANNER_LABELS.get(name, name)}: "
        f"{STATE_LABELS.get(_state_name(state), _state_name(state))}"
        for name, state in states.items()
        if _state_name(state) != "ok"
    ]
    files = report.get("skipped_files") or 0
    if isinstance(files, int) and files > 0:
        skipped.append(f"{files} file(s) were not read")
    return skipped


def render_html_report(report: Mapping[str, Any], generated_at: datetime | None = None) -> str:
    """Return one self-contained HTML document for ``report``.

    ``generated_at`` is supplied by tests so the date in the document is
    predictable; left alone, the current UTC time is used.
    """
    moment = generated_at or datetime.now(timezone.utc)
    verdict = str(report.get("verdict", "Scan incomplete"))
    counts = report.get("counts") or {}
    findings = report.get("findings") or []
    notes = report.get("notes") or []
    history = report.get("history") or {}

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>ShipSafe report - {html.escape(verdict)}</title>",
        f"<style>{STYLE}</style></head><body><main>",
        "<h1>ShipSafe report</h1>",
        f'<p class="meta">Date: {html.escape(moment.strftime("%Y-%m-%d %H:%M UTC"))}'
        f" &middot; ShipSafe {html.escape(VERSION)}</p>",
        f'<p class="meta">Source: {html.escape(str(report.get("source", "unknown")))}</p>',
        f'<p class="verdict" data-kind="{verdict_kind(verdict)}">'
        f"{html.escape(verdict)}</p>",
        _counts_paragraph(counts),
        "<h2>Checks run</h2>",
        _list(checks_run(report), "No check finished."),
        "<h2>Checks skipped</h2>",
        _list(checks_skipped(report), "Nothing was skipped."),
        "<h2>Limitations</h2>",
        _list(list(LIMITATIONS), "None recorded."),
    ]

    if notes:
        parts.extend(["<h2>Notes</h2>", _list([str(note) for note in notes], "")])

    parts.append("<h2>Findings</h2>")
    if findings:
        parts.append(_findings_table(findings))
    else:
        parts.append("<p>No finding was reported by the checks that ran.</p>")

    if isinstance(history, Mapping) and history.get("scanned"):
        parts.extend(["<h2>Git history</h2>", _history_section(history)])

    parts.extend(
        [
            "<footer>This report covers only what ShipSafe's four scanners "
            "looked at. It is not a statement that the code is free of problems."
            "</footer>",
            "</main></body></html>",
        ]
    )
    return "\n".join(parts) + "\n"


def _counts_paragraph(counts: Any) -> str:
    if not isinstance(counts, Mapping):
        return "<p>Counts were not recorded.</p>"
    ordered = ("critical", "high", "medium", "low")
    pieces = [
        f"{int(counts.get(name, 0))} {name}" for name in ordered if counts.get(name)
    ]
    text = ", ".join(pieces) if pieces else "no findings"
    return f"<p>Findings: {html.escape(text)}</p>"


def _list(items: Sequence[str], empty: str) -> str:
    if not items:
        return f"<p>{html.escape(empty)}</p>" if empty else ""
    rows = "".join(f"<li>{html.escape(item)}</li>" for item in items)
    return f"<ul>{rows}</ul>"


def _findings_table(findings: Sequence[Any]) -> str:
    rows: list[str] = []
    for item in findings:
        if not isinstance(item, Mapping):
            continue
        severity = str(item.get("severity", ""))
        location = f"{item.get('file', '')}:{item.get('line', '')}"
        rows.append(
            "<tr>"
            f'<td class="severity" data-severity="{html.escape(severity)}">'
            f"{html.escape(severity)}</td>"
            f"<td>{html.escape(str(item.get('rule', '')))}</td>"
            f"<td>{html.escape(location)}</td>"
            f"<td><pre><code>{html.escape(str(item.get('masked_snippet', '')))}"
            "</code></pre></td>"
            "</tr>"
        )
    header = (
        "<tr><th>Severity</th><th>Rule</th><th>Location</th>"
        "<th>Masked source line</th></tr>"
    )
    return f"<table>{header}{''.join(rows)}</table>"


def _history_section(history: Mapping[str, Any]) -> str:
    complete = bool(history.get("complete"))
    state = "complete" if complete else "not complete"
    parts = [
        f"<p>The history scan was {html.escape(state)}: "
        f"{int(history.get('commits_scanned', 0))} commit(s) examined.</p>"
    ]
    notes = history.get("notes") or []
    if notes:
        parts.append(_list([str(note) for note in notes], ""))
    findings = history.get("findings") or []
    if not findings:
        parts.append("<p>No deleted secret was reported by this history scan.</p>")
        return "".join(parts)
    rows = []
    for item in findings:
        if not isinstance(item, Mapping):
            continue
        rows.append(
            "<tr>"
            f'<td class="severity" data-severity="{html.escape(str(item.get("severity", "")))}">'
            f"{html.escape(str(item.get('severity', '')))}</td>"
            f"<td>{html.escape(str(item.get('rule', '')))}</td>"
            f"<td>{html.escape(str(item.get('commit_short', '')))}</td>"
            f"<td>{html.escape(str(item.get('file', '')))}:"
            f"{html.escape(str(item.get('line', '')))}</td>"
            f"<td><pre><code>{html.escape(str(item.get('masked_snippet', '')))}"
            "</code></pre></td>"
            "</tr>"
        )
    header = (
        "<tr><th>Severity</th><th>Rule</th><th>Commit</th><th>Location</th>"
        "<th>Masked source line</th></tr>"
    )
    parts.append(f"<table>{header}{''.join(rows)}</table>")
    return "".join(parts)
