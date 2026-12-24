"""Parse dependency manifests into a list of dependencies to check.

Only two manifest formats are read, as blueprint section 3 says: `package.json`
and `requirements.txt`. Nothing from the scanned project is executed, and no
configuration file from the project (such as `.npmrc`) is read, because
blueprint section 8 forbids using the scanned project's configuration.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

NPM = "npm"
PYPI = "pypi"

# OSV ecosystem names, which are case-sensitive (see the OSV API documentation).
OSV_ECOSYSTEM = {NPM: "npm", PYPI: "PyPI"}

PACKAGE_JSON_SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)

NPM_EXACT_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
NPM_ALIAS = re.compile(r"^npm:(?P<rest>.+)$")
NPM_NON_REGISTRY_PREFIXES = (
    "git+",
    "git:",
    "github:",
    "bitbucket:",
    "gitlab:",
    "file:",
    "link:",
    "workspace:",
    "portal:",
    "http://",
    "https://",
)
NPM_SHORTHAND = re.compile(r"^[\w.-]+/[\w.-]+(?:#.*)?$")
NPM_NAME = re.compile(r"^(?:@[^\s/@]+/)?[^\s/@]+$")

REQUIREMENT_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"\s*(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<spec>[^;]*)"
    r"(?:;(?P<marker>.*))?$"
)
PYPI_EXACT_PIN = re.compile(r"^==\s*(?P<version>[A-Za-z0-9][A-Za-z0-9.+!-]*)$")
PYPI_URL_REFERENCE = re.compile(r"@\s*(?P<url>\S+)")
PRIVATE_INDEX_OPTIONS = ("--index-url", "-i", "--extra-index-url", "--find-links", "-f")

MAX_MANIFEST_LINES = 20000
MAX_DEPENDENCIES = 2000


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    spec: str
    file: str
    line: int
    raw_line: str
    pinned_version: str | None
    resolvable: bool
    skip_reason: str | None = None

    @property
    def osv_ecosystem(self) -> str:
        return OSV_ECOSYSTEM[self.ecosystem]


@dataclass
class ManifestResult:
    dependencies: list[Dependency]
    notes: list[str]
    parse_failed: bool = False
    # Manifest files whose dependencies could not be read completely. A finding
    # in one of these that disappears is not confirmed fixed, because the new
    # scan never saw the whole file.
    failed_files: set[str] = field(default_factory=set)


def normalise_pypi_name(name: str) -> str:
    """PEP 503 normalisation: lowercase, and runs of `-`, `_`, `.` become `-`."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_package_json(path: str, text: str) -> ManifestResult:
    result = ManifestResult(dependencies=[], notes=[])
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        result.notes.append("package.json is not valid JSON, so its dependencies were not checked.")
        result.parse_failed = True
        result.failed_files.add(path)
        return result
    if not isinstance(document, dict):
        result.notes.append("package.json is not a JSON object, so its dependencies were not checked.")
        result.parse_failed = True
        result.failed_files.add(path)
        return result

    line_numbers = _package_json_line_numbers(text)
    for section in PACKAGE_JSON_SECTIONS:
        entries = document.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if len(result.dependencies) >= MAX_DEPENDENCIES:
                result.notes.append("Too many dependencies to check; the rest were skipped.")
                result.parse_failed = True
                result.failed_files.add(path)
                return result
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            dependency = _npm_dependency(path, name, spec, line_numbers.get((section, name), 1))
            if dependency is not None:
                result.dependencies.append(dependency)
    return result


def _npm_dependency(path: str, name: str, spec: str, line: int) -> Dependency | None:
    raw_line = f'"{name}": "{spec}"'
    cleaned = spec.strip()
    if not NPM_NAME.match(name) or ".." in name:
        return Dependency(
            ecosystem=NPM,
            name=name,
            spec=spec,
            file=path,
            line=line,
            raw_line=raw_line,
            pinned_version=None,
            resolvable=False,
            skip_reason="the package name is not a valid registry name",
        )

    target_name = name
    alias = NPM_ALIAS.match(cleaned)
    if alias:
        rest = alias.group("rest")
        at_index = rest.rfind("@")
        if at_index > 0:
            target_name, cleaned = rest[:at_index], rest[at_index + 1 :]
        else:
            target_name, cleaned = rest, ""

    lowered = cleaned.lower()
    if lowered.startswith(NPM_NON_REGISTRY_PREFIXES) or NPM_SHORTHAND.match(cleaned):
        return Dependency(
            ecosystem=NPM,
            name=target_name,
            spec=spec,
            file=path,
            line=line,
            raw_line=raw_line,
            pinned_version=None,
            resolvable=False,
            skip_reason="it comes from a URL, a git repository or a local path, not the public registry",
        )

    pinned = cleaned if NPM_EXACT_VERSION.match(cleaned) else None
    return Dependency(
        ecosystem=NPM,
        name=target_name,
        spec=spec,
        file=path,
        line=line,
        raw_line=raw_line,
        pinned_version=pinned,
        resolvable=True,
    )


def _package_json_line_numbers(text: str) -> dict[tuple[str, str], int]:
    """Map (section, dependency name) to the line it is declared on.

    JSON has no line information once parsed, so the raw text is scanned. A
    minified file simply yields line 1 for everything.
    """
    found: dict[tuple[str, str], int] = {}
    section: str | None = None
    depth = 0
    entry = re.compile(r'^\s*"(?P<key>[^"]+)"\s*:\s*')
    for number, line in enumerate(text.splitlines(), start=1):
        if number > MAX_MANIFEST_LINES:
            break
        if section is None:
            match = entry.match(line)
            if match and match.group("key") in PACKAGE_JSON_SECTIONS and "{" in line:
                section = match.group("key")
                depth = line.count("{") - line.count("}")
            continue
        if depth == 1:
            match = entry.match(line)
            if match:
                found.setdefault((section, match.group("key")), number)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            section = None
            depth = 0
    return found


def parse_requirements(path: str, text: str) -> ManifestResult:
    result = ManifestResult(dependencies=[], notes=[])
    private_index = False
    includes: list[str] = []

    for number, raw in _logical_lines(text):
        if len(result.dependencies) >= MAX_DEPENDENCIES:
            result.notes.append("Too many dependencies to check; the rest were skipped.")
            result.parse_failed = True
            result.failed_files.add(path)
            break
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("-"):
            option = line.split()[0]
            if option in PRIVATE_INDEX_OPTIONS:
                private_index = True
            elif option in {"-r", "--requirement", "-c", "--constraint"}:
                includes.append(option)
            continue

        dependency = _pypi_dependency(path, line, number)
        if dependency is not None:
            result.dependencies.append(dependency)

    if private_index:
        result.notes.append(
            "requirements.txt points at another package index, so its packages "
            "cannot be checked on the public registry."
        )
        result.dependencies = [
            Dependency(
                ecosystem=item.ecosystem,
                name=item.name,
                spec=item.spec,
                file=item.file,
                line=item.line,
                raw_line=item.raw_line,
                pinned_version=None,
                resolvable=False,
                skip_reason="the file points at another package index",
            )
            for item in result.dependencies
        ]
    if includes:
        result.notes.append(
            "requirements.txt includes or constrains another file, which was not read."
        )
        result.parse_failed = True
        # Part of this manifest lives in a file ShipSafe does not read, so a
        # finding that disappears from it is not confirmed fixed.
        result.failed_files.add(path)
    return result


def _logical_lines(text: str):
    """Yield (first line number, joined line) with backslash continuations."""
    buffer = ""
    start = 1
    for number, line in enumerate(text.splitlines(), start=1):
        if number > MAX_MANIFEST_LINES:
            break
        if not buffer:
            start = number
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        yield start, buffer
        buffer = ""
    if buffer:
        yield start, buffer


def _strip_comment(line: str) -> str:
    return re.sub(r"(?:^|\s)#.*$", "", line)


def _pypi_dependency(path: str, line: str, number: int) -> Dependency | None:
    match = REQUIREMENT_LINE.match(line)
    if not match:
        return None
    name = normalise_pypi_name(match.group("name"))
    spec = (match.group("spec") or "").strip()
    url_reference = PYPI_URL_REFERENCE.search(spec)
    # Options such as --hash follow the specifier; they are not part of it.
    spec = spec.split()[0] if spec else ""
    raw_line = line

    if url_reference:
        return Dependency(
            ecosystem=PYPI,
            name=name,
            spec=spec,
            file=path,
            line=number,
            raw_line=raw_line,
            pinned_version=None,
            resolvable=False,
            skip_reason="it is installed from a URL, not from the public registry",
        )

    pin = PYPI_EXACT_PIN.match(spec)
    pinned = pin.group("version") if pin else None
    return Dependency(
        ecosystem=PYPI,
        name=name,
        spec=spec,
        file=path,
        line=number,
        raw_line=raw_line,
        pinned_version=pinned,
        resolvable=True,
    )


def parse_manifests(files: list[tuple[str, str]]) -> ManifestResult:
    """Read every manifest in a source tree."""
    combined = ManifestResult(dependencies=[], notes=[])
    for path, text in files:
        name = path.rsplit("/", 1)[-1]
        if name == "package.json":
            parsed = parse_package_json(path, text)
        elif name.startswith("requirements") and name.endswith(".txt"):
            parsed = parse_requirements(path, text)
        else:
            continue
        combined.dependencies.extend(parsed.dependencies)
        for note in parsed.notes:
            if note not in combined.notes:
                combined.notes.append(note)
        combined.parse_failed = combined.parse_failed or parsed.parse_failed
        combined.failed_files.update(parsed.failed_files)
    return combined
