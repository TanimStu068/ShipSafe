"""One self-contained HTML report for a finished scan.

The file holds its own stylesheet, so it opens from disk with no network, no
script and no external asset. Every value that came from a scan - a path, a
rule name, a note, a masked snippet - is escaped before it is written, so
scanned text is shown as text and can never become markup.

The report states the date it was made, the checks that ran, the checks that
did not run, and the limits of what ShipSafe looked at, so a reader cannot read
a green verdict as a complete review.

The look matches the web app: deep navy ground, layered panels, thin borders,
one blue-cyan accent, and red, amber and green only for a status.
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

SEVERITY_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

SEVERITY_ORDER = ("critical", "high", "medium", "low")

# Status colours only. The accent is the one interactive blue-cyan.
SEVERITY_TONE = {
    "critical": "red",
    "high": "red",
    "medium": "amber",
    "low": "accent",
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
:root { color-scheme: dark;
  --bg: #060b16; --panel: #0f1a2e; --panel-2: #14223a;
  --line: #1d2b45; --line-strong: #2b3d5e;
  --text: #e7eefb; --text-2: #b6c4dc; --muted: #8c9db9;
  --accent: #38bdf8; --accent-soft: rgba(56,189,248,.12);
  --red: #f0616d; --amber: #f2b84b; --green: #46c08a;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2.5rem 1.25rem; background: var(--bg);
  color: var(--text); font: 15px/1.6 ui-sans-serif, system-ui, -apple-system,
  "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
main { max-width: 68rem; margin: 0 auto; display: flex; flex-direction: column;
  gap: 1.5rem; }
h1 { font-size: 1.75rem; line-height: 1.2; letter-spacing: -.01em; margin: 0; }
h2 { font-size: 1.1rem; line-height: 1.3; margin: 0; }
h3 { font-size: .95rem; margin: 0; }
p { margin: 0; }
.eyebrow { font-size: .72rem; font-weight: 600; letter-spacing: .08em;
  text-transform: uppercase; color: var(--muted); }
.panel { background: var(--panel); border: 1px solid var(--line);
  border-radius: 14px; padding: 1.25rem; display: flex; flex-direction: column;
  gap: 1rem; }
.sub { background: var(--panel-2); border: 1px solid var(--line);
  border-radius: 10px; padding: .9rem; }
.stack { display: flex; flex-direction: column; gap: .6rem; }
.row { display: flex; flex-wrap: wrap; align-items: center; gap: .6rem; }
.meta { color: var(--muted); font-size: .8rem; }
.muted { color: var(--muted); }
.mono { font-family: var(--mono); font-size: .8rem; word-break: break-word; }
.verdict { border-radius: 14px; padding: 1.25rem; background: var(--panel);
  border: 1px solid var(--line); display: flex; flex-direction: column;
  gap: .6rem; }
.verdict .word { font-size: 1.6rem; font-weight: 650; line-height: 1.2; }
.verdict[data-kind="block"] { border-color: rgba(240,97,109,.5); }
.verdict[data-kind="block"] .word { color: var(--red); }
.verdict[data-kind="review"] { border-color: rgba(242,184,75,.5); }
.verdict[data-kind="review"] .word { color: var(--amber); }
.verdict[data-kind="none"] { border-color: rgba(70,192,138,.5); }
.verdict[data-kind="none"] .word { color: var(--green); }
.verdict[data-kind="incomplete"] { border-color: rgba(242,184,75,.5); }
.verdict[data-kind="incomplete"] .word { color: var(--amber); }
.summary { display: grid; gap: 1rem; grid-template-columns: 1fr; }
@media (min-width: 56rem) {
  .summary { grid-template-columns: 13rem minmax(0, 1fr); }
}
.counts { display: grid; gap: .6rem;
  grid-template-columns: repeat(auto-fit, minmax(7rem, 1fr)); margin: 0; }
.counts div { background: var(--panel-2); border: 1px solid var(--line);
  border-radius: 10px; padding: .7rem .8rem; }
.counts dt { color: var(--text-2); font-size: .8rem; }
.counts dd { margin: .15rem 0 0; font-size: 1.6rem; font-weight: 650;
  font-variant-numeric: tabular-nums; }
.scanners { display: grid; gap: .6rem; list-style: none; margin: 0; padding: 0;
  grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); }
.scanners li { background: var(--panel-2); border: 1px solid var(--line);
  border-radius: 10px; padding: .8rem; display: flex; flex-direction: column;
  gap: .35rem; }
.badge { display: inline-flex; align-items: center; gap: .35rem;
  border: 1px solid var(--line-strong); border-radius: 6px; padding: .1rem .5rem;
  font-size: .72rem; font-weight: 600; color: var(--text-2); }
.badge[data-tone="red"] { border-color: rgba(240,97,109,.55); color: var(--red); }
.badge[data-tone="amber"] { border-color: rgba(242,184,75,.55); color: var(--amber); }
.badge[data-tone="green"] { border-color: rgba(70,192,138,.55); color: var(--green); }
.badge[data-tone="accent"] { border-color: rgba(56,189,248,.38);
  color: var(--accent); background: var(--accent-soft); }
ul.bullets { margin: 0; padding-left: 1.1rem; color: var(--text-2);
  font-size: .9rem; }
ul.bullets li { margin: .25rem 0; }
/* Findings are stacked cards, not a table: every row keeps its severity, rule,
   location and masked line on their own readable line at any width, so a long
   path never has to be squeezed into a column. */
.findings { list-style: none; margin: 0; padding: 0; display: flex;
  flex-direction: column; gap: .6rem; }
.findings > li { background: var(--panel-2); border: 1px solid var(--line);
  border-radius: 10px; padding: .7rem .8rem; display: flex; flex-direction: column;
  gap: .35rem; }
.findings .head { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
.findings .rule { font-weight: 600; font-size: .9rem; }
/* A label written before the value, so the stack reads without column headers. */
.findings .label { color: var(--muted); font-size: .72rem; font-weight: 600;
  letter-spacing: .06em; text-transform: uppercase; margin-right: .35rem; }
pre { margin: 0; white-space: pre-wrap; word-break: break-word;
  font-family: var(--mono); font-size: .78rem; }
.snippet { background: var(--bg); border: 1px solid var(--line);
  border-radius: 6px; padding: .35rem .5rem; display: block; }
footer { color: var(--muted); font-size: .8rem; }
@media print { body { background: #fff; color: #111; }
  .panel, .verdict, .sub, .counts div, .scanners li { background: #fff;
    border-color: #bbb; } }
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
    states = report.get("scanner_states") or {}
    source = str(report.get("source", "unknown"))

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>ShipSafe report - {html.escape(verdict)}</title>",
        f"<style>{STYLE}</style></head><body><main>",
        '<header class="stack">',
        '<p class="eyebrow">ShipSafe report</p>',
        f"<h1>{html.escape(source_label(source))}</h1>",
        f'<p class="meta">Date: {html.escape(moment.strftime("%Y-%m-%d %H:%M UTC"))}'
        f" &middot; ShipSafe {html.escape(VERSION)}</p>",
        "</header>",
        _verdict_card(verdict, report),
        _summary(counts, findings, states),
        '<section class="panel"><h2>Checks run</h2>',
        _list(checks_run(report), "No check finished."),
        "</section>",
        '<section class="panel"><h2>Checks skipped</h2>',
        _list(checks_skipped(report), "Nothing was skipped."),
        "</section>",
        '<section class="panel"><h2>Limitations</h2>',
        _list(list(LIMITATIONS), "None recorded."),
        "</section>",
    ]

    if notes:
        parts.extend(
            [
                '<section class="panel"><h2>Notes</h2>',
                _list([str(note) for note in notes], ""),
                "</section>",
            ]
        )

    parts.append('<section class="panel"><h2>Findings</h2>')
    if findings:
        parts.append(_findings_table(findings))
    else:
        parts.append("<p>No finding was reported by the checks that ran.</p>")
    parts.append("</section>")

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


def source_label(source: str) -> str:
    """What the reader would call this source, rather than a raw path."""
    if source.startswith("demo:"):
        return "ShipSafe's own demo app"
    if source == "zip":
        return "Uploaded ZIP"
    if source.startswith("github:"):
        return source.split(":", 1)[1]
    return source


def _verdict_card(verdict: str, report: Mapping[str, Any]) -> str:
    """The verdict, with an incomplete label beside it when a scanner failed."""
    states = report.get("scanner_states") or {}
    incomplete = any(_state_name(state) != "ok" for state in states.values())
    files = report.get("skipped_files") or 0
    rows = [
        f'<section class="verdict" data-kind="{verdict_kind(verdict)}">',
        '<p class="eyebrow">Verdict</p>',
        f'<p class="word">{html.escape(verdict)}</p>',
    ]
    if incomplete:
        rows.append(
            '<p><span class="badge" data-tone="amber">Results are incomplete</span></p>'
            '<p class="muted">A scanner did not finish, so this report does not '
            "cover everything.</p>"
        )
    if isinstance(files, int) and files > 0:
        rows.append(
            f'<p class="muted">{files} file(s) were skipped, so they were not '
            "checked.</p>"
        )
    rows.append("</section>")
    return "".join(rows)


def _summary(counts: Any, findings: Sequence[Any], states: Mapping[str, Any]) -> str:
    """The severity donut, the count cards and the four scanner cards."""
    return (
        '<section class="summary">'
        f'<div class="panel"><h2>Findings by severity</h2>{_donut(counts, len(findings))}</div>'
        '<div class="stack">'
        f'<section class="panel"><h2>Counts</h2>{_counts(counts)}</section>'
        f'<section class="panel"><h2>Scanners</h2>{_scanner_cards(states)}</section>'
        "</div>"
        "</section>"
    )


def _donut(counts: Any, total: int) -> str:
    """A donut of the severity counts, drawn as SVG with no chart library."""
    size = 160
    stroke = 16
    radius = (size - stroke) / 2
    circumference = 2 * 3.141592653589793 * radius
    values = {
        name: int(counts.get(name, 0)) if isinstance(counts, Mapping) else 0
        for name in SEVERITY_ORDER
    }
    shown = sum(values.values())
    label = ", ".join(
        f"{values[name]} {SEVERITY_LABELS[name].lower()}" for name in SEVERITY_ORDER
    )
    tone_var = {
        "red": "var(--red)",
        "amber": "var(--amber)",
        "accent": "var(--accent)",
    }
    arcs: list[str] = []
    offset = 0.0
    for name in SEVERITY_ORDER:
        if values[name] <= 0 or shown <= 0:
            continue
        dash = values[name] / shown * circumference
        gap = 1.5 if shown > 1 else 0
        arcs.append(
            '<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="{colour}" '
            'stroke-width="{w}" stroke-dasharray="{dash} {rest}" '
            'stroke-dashoffset="{offset}" transform="rotate(-90 {c} {c})" />'.format(
                c=size / 2,
                r=radius,
                w=stroke,
                colour=tone_var[SEVERITY_TONE[name]],
                dash=max(dash - gap, 0),
                rest=circumference,
                offset=-offset,
            )
        )
        offset += dash
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" '
        f'role="img" aria-label="Findings by severity: {html.escape(label)}">'
        f'<circle cx="{size / 2}" cy="{size / 2}" r="{radius}" fill="none" '
        f'stroke="var(--line)" stroke-width="{stroke}" />'
        f'{"".join(arcs)}'
        f'<text x="50%" y="47%" text-anchor="middle" dominant-baseline="middle" '
        f'fill="var(--text)" font-size="30" font-weight="650">{total}</text>'
        f'<text x="50%" y="63%" text-anchor="middle" dominant-baseline="middle" '
        f'fill="var(--muted)" font-size="12">'
        f'{"finding" if total == 1 else "findings"}</text>'
        "</svg>"
    )


def _counts(counts: Any) -> str:
    if not isinstance(counts, Mapping):
        return "<p>Counts were not recorded.</p>"
    cells = [
        '<div><dt>Findings</dt><dd>{}</dd></div>'.format(
            sum(int(counts.get(name, 0)) for name in SEVERITY_ORDER)
        )
    ]
    for name in SEVERITY_ORDER:
        cells.append(
            f"<div><dt>{SEVERITY_LABELS[name]}</dt>"
            f'<dd>{int(counts.get(name, 0))}</dd></div>'
        )
    return f'<dl class="counts">{"".join(cells)}</dl>'


def _scanner_cards(states: Mapping[str, Any]) -> str:
    """One card per scanner, with its state as a word and a status colour."""
    if not states:
        return "<p>No scanner state was recorded.</p>"
    rows: list[str] = []
    for name, state in states.items():
        plain = _state_name(state)
        word = STATE_LABELS.get(plain, plain)
        tone = "green" if plain == "ok" else "amber"
        rows.append(
            "<li>"
            f'<span class="row"><span>{html.escape(SCANNER_LABELS.get(name, name))}</span>'
            f'<span class="badge" data-tone="{tone}">{html.escape(word)}</span></span>'
            "</li>"
        )
    return f'<ul class="scanners">{"".join(rows)}</ul>'


def _list(items: Sequence[str], empty: str) -> str:
    if not items:
        return f"<p>{html.escape(empty)}</p>" if empty else ""
    rows = "".join(f"<li>{html.escape(item)}</li>" for item in items)
    return f'<ul class="bullets">{rows}</ul>'


def _findings_table(findings: Sequence[Any]) -> str:
    """Every finding as a stacked card: severity, rule, location, masked line."""
    rows: list[str] = []
    for item in findings:
        if not isinstance(item, Mapping):
            continue
        severity = str(item.get("severity", ""))
        location = f"{item.get('file', '')}:{item.get('line', '')}"
        rows.append(
            "<li>"
            '<div class="head">'
            f'<span class="badge" data-tone="{html.escape(SEVERITY_TONE.get(severity, "accent"))}">'
            f"{html.escape(severity)}</span>"
            f'<span class="rule">{html.escape(str(item.get("rule", "")))}</span>'
            "</div>"
            '<div class="mono">'
            '<span class="label">Location</span>'
            f"{html.escape(location)}</div>"
            f'<pre class="snippet"><code>{html.escape(str(item.get("masked_snippet", "")))}'
            "</code></pre>"
            "</li>"
        )
    return f'<ul class="findings">{"".join(rows)}</ul>'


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
        severity = str(item.get("severity", ""))
        location = f"{item.get('file', '')}:{item.get('line', '')}"
        rows.append(
            "<li>"
            '<div class="head">'
            f'<span class="badge" data-tone="{html.escape(SEVERITY_TONE.get(severity, "accent"))}">'
            f"{html.escape(severity)}</span>"
            f'<span class="rule">{html.escape(str(item.get("rule", "")))}</span>'
            "</div>"
            '<div class="mono">'
            '<span class="label">Commit</span>'
            f'{html.escape(str(item.get("commit_short", "")))}</div>'
            '<div class="mono">'
            '<span class="label">Location</span>'
            f"{html.escape(location)}</div>"
            f'<pre class="snippet"><code>{html.escape(str(item.get("masked_snippet", "")))}'
            "</code></pre>"
            "</li>"
        )
    parts.append(f'<ul class="findings">{"".join(rows)}</ul>')
    return "".join(parts)
