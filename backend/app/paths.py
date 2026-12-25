"""What kind of file a finding is in, decided from its path alone.

A report full of findings in ``*.test.ts`` and ``corpus.ts`` reads very
differently from the same findings in ``src/config.ts``. This module labels a
path so the report can say "this looks like test or example data" next to a
finding.

The label is only ever a hint shown beside a finding. ShipSafe never hides a
finding, never lowers its severity and never changes the verdict because of
this label: a real secret committed in a test file is still a real secret, and
a test fixture that leaks a live key is exactly the case that matters.

Nothing from the file's contents is read, so the label cannot be influenced by
what the scanned project contains beyond its file names.
"""

from __future__ import annotations

import re

TEST = "test"
EXAMPLE = "example"
SOURCE = "source"

# A path segment that means the directory holds tests.
_TEST_DIRECTORY = re.compile(
    r"^(?:tests?|__tests__|spec|specs|e2e|integration|fixtures?|"
    r"testdata|test-data|__fixtures__|__mocks__)$",
    re.IGNORECASE,
)

# A file name that means the file is a test.
_TEST_FILE = re.compile(
    r"(?:"
    r"\.(?:test|spec)\.[A-Za-z0-9]+"  # foo.test.ts, foo.spec.js
    r"|^test_[^/]*\.py$"  # test_foo.py
    r"|[^/]*_test\.(?:py|go|rb|js|ts)$"  # foo_test.py, foo_test.go
    r"|^conftest\.py$"
    r"|^setup_test\.py$"
    r")$",
    re.IGNORECASE,
)

# A path segment or file name that means the file holds sample data, a
# documented example or a benchmark corpus rather than code that ships.
_EXAMPLE_DIRECTORY = re.compile(
    r"^(?:examples?|samples?|demo|demos|corpus|corpora|benchmark|benchmarks|"
    r"docs?|doc|storybook|__stories__)$",
    re.IGNORECASE,
)

_EXAMPLE_FILE = re.compile(
    r"(?:"
    r"^README(?:\.[A-Za-z0-9]+)*$"
    r"|^CONTRIBUTING(?:\.[A-Za-z0-9]+)*$"
    r"|^SECURITY(?:\.[A-Za-z0-9]+)*$"
    r"|^CHANGELOG(?:\.[A-Za-z0-9]+)*$"
    r"|^LICENSE(?:\.[A-Za-z0-9]+)*$"
    # A module that holds labelled samples or a benchmark corpus rather than
    # code that ships, whatever directory it sits in.
    r"|^(?:corpus|corpora|samples?|seed-?data|benchmark|mock-?data)"
    r"(?:\.[A-Za-z0-9]+)*$"
    r"|\.example$"  # .env.example
    r"|\.sample$"
    r"|\.template$"
    r"|\.dist$"
    r"|^[^/]*\.(?:md|mdx|rst|txt|adoc)$"
    r")$",
    re.IGNORECASE,
)

# A ``.txt`` file that is a dependency manifest rather than prose. It is read
# for real packages, so it must never be labelled as example data.
_MANIFEST_TEXT_FILE = re.compile(
    r"^(?:requirements(?:-[A-Za-z0-9_]+)?|constraints|dev-requirements|"
    r"requirements-dev|requirements-test)\.txt$",
    re.IGNORECASE,
)

# A directory of dependency manifests.
_MANIFEST_DIRECTORY = re.compile(r"^requirements$", re.IGNORECASE)


def classify_path(path: str) -> str:
    """``test``, ``example`` or ``source`` for one project-relative path.

    ``test`` wins over ``example``: a file under ``tests/fixtures/`` is test
    data even though ``fixtures`` also appears in the example list.
    """
    if not path:
        return SOURCE
    normalised = path.replace("\\", "/")
    parts = [part for part in normalised.split("/") if part]
    if not parts:
        return SOURCE
    name = parts[-1]
    directories = parts[:-1]

    if any(_TEST_DIRECTORY.match(part) for part in directories):
        return TEST
    if _TEST_FILE.search(name):
        return TEST
    if any(_EXAMPLE_DIRECTORY.match(part) for part in directories):
        return EXAMPLE
    # A ``requirements/`` directory holds dependency manifests, not prose, so
    # the ``.txt`` files inside it are still read as source.
    if _MANIFEST_DIRECTORY.match(name) or (
        name.lower().endswith(".txt")
        and any(_MANIFEST_DIRECTORY.match(part) for part in directories)
    ):
        return SOURCE
    if _MANIFEST_TEXT_FILE.match(name):
        return SOURCE
    if _EXAMPLE_FILE.search(name):
        return EXAMPLE
    return SOURCE


def is_test_or_example(path: str) -> bool:
    return classify_path(path) in (TEST, EXAMPLE)
