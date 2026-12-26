"""Private key blocks: what counts as a real key, and what must never be shown.

A PEM-style private key block is reported as critical only when the header is
followed by a plausible body: enough base64 that could really be key material,
using enough of the alphabet and decoding to enough bytes.

Whether the block is closed does not matter: a real key that was cut off after
the first body line still puts key material in the repository, so it is still
critical. Only a body too short, too repetitive or too small to be a key - a
header on its own, a placeholder such as ``MIIE...`` - is reported as a low
"Possible test placeholder" finding instead of being hidden. The reader still
sees that a key block was written there.

Nothing about the path is consulted. A real key in a test file or a fixture is
still a real key, so test folders are never skipped.

Keys written with real line breaks and keys written in one string with ``\\n``
between the parts are both recognised, and so are the encrypted PEM formats
(``ENCRYPTED PRIVATE KEY``, and ``RSA PRIVATE KEY`` with ``Proc-Type`` and
``DEK-Info`` attributes).

Key material never leaves this module in a form that is stored, logged,
printed or sent. Callers receive the line the header sits on, the verdict, and
the pieces of text that must be redacted before anything is shown.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from ..models import Severity

PRIVATE_KEY_RULE = "private-key-block"
PRIVATE_KEY_PLACEHOLDER_RULE = "private-key-placeholder"

# Both rules a private key block can produce.
KEY_RULES = frozenset({PRIVATE_KEY_RULE, PRIVATE_KEY_PLACEHOLDER_RULE})

# Every PEM-style private key header: the plain ones, "ENCRYPTED PRIVATE KEY",
# "OPENSSH PRIVATE KEY" and "PGP PRIVATE KEY BLOCK".
PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
)
PRIVATE_KEY_FOOTER = re.compile(
    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
)
# A key written in one string separates its parts with the two characters \n
# rather than with a real line break, so both are treated as separators.
_KEY_SEPARATOR = re.compile(r"(?:\r\n|\r|\n|\\r\\n|\\r|\\n)")
# A PEM attribute such as "Proc-Type: 4,ENCRYPTED" or "DEK-Info: AES-256-CBC,...".
# It belongs to the block but is not key material.
_KEY_ATTRIBUTE = re.compile(r"[A-Za-z][A-Za-z0-9-]*:[^\r\n\\]*")
_KEY_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# A line of a block that was never closed: base64, or an attribute. The scan of
# an unclosed block stops at the first line that is neither, so it can never
# swallow the rest of a file.
_KEY_MATERIAL_LINE = re.compile(r"(?:[A-Za-z0-9+/]{8,}={0,2}|[A-Za-z][A-Za-z0-9-]*:[^\r\n\\]*)$")

# The shortest body a real key has: an Ed25519 key in PKCS#8 is 64 base64
# characters. Anything shorter cannot be key material.
MIN_KEY_BODY_CHARS = 48
# A real key body is base64 of random bytes, so it uses most of the alphabet.
# A filler such as "xxxx..." or "AAAA..." does not.
MIN_KEY_DISTINCT_CHARS = 8
# The shortest body that decodes to something a key could be made of.
MIN_KEY_BODY_BYTES = 32
# How much text after a header is read before the block is called cut off.
MAX_KEY_BODY_CHARS = 200_000
# How many lines of an unclosed block are treated as key material.
MAX_UNCLOSED_LINES = 100


@dataclass(frozen=True)
class KeyBlock:
    """One private key block found in a text.

    ``line_number`` is the line the header sits on and ``end_line_number`` the
    last line that belongs to the block. ``line_text`` is the header's own
    line, which is what a snippet shows once ``secrets`` has been redacted.
    ``secrets`` holds the text that must never be shown: everything after the
    header on the header's line, and every following line of the block. A key
    written in one string keeps its whole body on the header's line, which is
    why the rest of that line is redacted rather than only the base64 runs.
    ``raw`` is the block exactly as it was written, for callers that compare
    one text with another in memory; it is never stored or returned.
    """

    line_number: int
    end_line_number: int
    severity: Severity
    rule: str
    line_text: str
    secrets: tuple[str, ...]
    raw: str


def key_blocks(text: str) -> list[KeyBlock]:
    """Every private key block in ``text``, in the order they appear."""
    blocks: list[KeyBlock] = []
    for match in PRIVATE_KEY_HEADER.finditer(text):
        line_number = text.count("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        if line_end == -1:
            line_end = len(text)
        window = text[match.end() : match.end() + MAX_KEY_BODY_CHARS]
        footer = PRIVATE_KEY_FOOTER.search(window)

        if footer is not None:
            region = window[: footer.start()]
            block_end = match.end() + footer.end()
            body = _key_body(region)
            plausible = _body_is_plausible(body)
            following = [
                item.strip()
                for item in region.splitlines()
                if item.strip()
            ]
        else:
            # A block that was never closed. Only lines that really look like
            # key material belong to it, so the rest of the file is still read.
            following = []
            consumed = 0
            for item in window.splitlines(keepends=True):
                if len(following) >= MAX_UNCLOSED_LINES:
                    break
                candidate = item.strip()
                if not candidate:
                    consumed += len(item)
                    continue
                if not _KEY_MATERIAL_LINE.match(candidate):
                    break
                following.append(candidate)
                consumed += len(item)
            block_end = match.end() + consumed
            # A key cut off before its footer still puts real key material in
            # the repository, so it is judged by the same body test.
            plausible = _body_is_plausible(_key_body("\n".join(following)))

        end_line_number = text.count("\n", 0, block_end) + 1
        rest_of_line = text[match.end() : line_end]
        secrets = tuple(
            part for part in (rest_of_line, *following) if part.strip()
        )
        blocks.append(
            KeyBlock(
                line_number=line_number,
                end_line_number=end_line_number,
                severity=Severity.CRITICAL if plausible else Severity.LOW,
                rule=PRIVATE_KEY_RULE if plausible else PRIVATE_KEY_PLACEHOLDER_RULE,
                line_text=text[match.start() : line_end],
                secrets=secrets,
                raw=text[match.start() : block_end],
            )
        )
    return blocks


def key_secrets(text: str) -> list[str]:
    """Every piece of key material in a whole text, for a masking pass."""
    found: list[str] = []
    for block in key_blocks(text):
        found.append(block.raw)
        found.extend(block.secrets)
    return found


def key_secrets_in_line(line: str) -> list[str]:
    """The text on one line that a key header must never let anyone read.

    Everything after the header on that line is returned, because a key
    written in one string keeps its body there. A line inside a block but
    without a header of its own cannot be recognised from the line alone, so
    callers that hold the whole text use :func:`key_secrets` instead.
    """
    match = PRIVATE_KEY_HEADER.search(line)
    if match is None:
        return []
    rest = line[match.end() :]
    return [rest] if rest.strip() else []


def has_key_header(line: str) -> bool:
    return PRIVATE_KEY_HEADER.search(line) is not None


def _key_body(region: str) -> str:
    """The base64 that could be key material inside one block."""
    without_attributes = _KEY_ATTRIBUTE.sub(" ", region)
    runs: list[str] = []
    for part in _KEY_SEPARATOR.split(without_attributes):
        runs.extend(_KEY_BASE64.findall(part))
    # Padding is added back before decoding, so it is dropped here: runs that
    # each end in "=" must not make the joined body undecodable.
    return "".join(runs).replace("=", "")


def _body_is_plausible(body: str) -> bool:
    """True when ``body`` is enough base64 to be real key material."""
    if len(body) < MIN_KEY_BODY_CHARS:
        return False
    if len(set(body)) < MIN_KEY_DISTINCT_CHARS:
        return False
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(raw) >= MIN_KEY_BODY_BYTES
