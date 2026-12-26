"""The one prompt ShipSafe writes for a finding.

The Finding screen shows this text under "Fix with Puku" so a reader can copy
it into their own coding agent, and the ``Fix with AI`` agent is given the very
same text. One builder, so what the reader copies and what the agent is asked
to do cannot drift apart.

The prompt holds only ShipSafe's own fields and the **masked** snippet, so it
can be shown, copied and sent without carrying a secret. Nothing a client sends
is ever used to build it: the finding is read from the database by id.
"""

from __future__ import annotations

from typing import Any

from .explanations import rule_help
from .masking import redact
from .scanners.secrets import secret_values_in_text

SNIPPET_MARKER = " — "


def snippet_code(masked_snippet: str) -> str:
    """The masked source line, without the note the scanners append to it."""
    index = masked_snippet.find(SNIPPET_MARKER)
    return masked_snippet if index == -1 else masked_snippet[:index]


def build_finding_prompt(finding: dict[str, Any]) -> str:
    """The prompt for one stored finding.

    ``finding`` is a stored row, so it carries the masked snippet and never a
    raw value. The snippet is masked a second time here, so a value that reached
    storage some other way still does not leave ShipSafe in this text. The
    suggested change is ShipSafe's own written text for the rule, so the prompt
    is the same whether or not a model is configured.
    """
    path = str(finding.get("file", ""))
    line = int(finding.get("line", 0) or 0)
    rule = str(finding.get("rule", ""))
    severity = str(finding.get("severity", ""))
    stored = str(finding.get("masked_snippet", ""))
    code = redact(snippet_code(stored), secret_values_in_text(stored, path))
    suggested = rule_help(rule, "en").fix

    lines = [
        f"Fix this finding in {path} at line {line}.",
        "",
        f"Rule: {rule}",
        f"Severity: {severity}",
        "",
        "The line as ShipSafe saw it (any secret is masked):",
        code,
        "",
        f"Suggested change: {suggested}",
        "",
        "Change only what is needed for this finding. Do not add new dependencies.",
        "Do not print or write any secret. Show me the diff when you are done.",
    ]
    return "\n".join(lines)


__all__ = ["build_finding_prompt", "snippet_code"]
