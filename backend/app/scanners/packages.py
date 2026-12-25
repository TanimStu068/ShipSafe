"""Package scanner: registry existence, age, name similarity and install scripts.

Blueprint section 3. What each outcome means:

- A package that is not on the public registry may simply be private, so the
  text says "not found on the public registry" and never "malware".
- "Very new" and "similar name" are warnings only.
- A registry that could not be reached produces no finding at all; the scanner
  reports that it failed, and the verdict becomes "Scan incomplete".
"""

from __future__ import annotations

import difflib
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from ..manifests import Dependency, ManifestResult
from ..masking import REDACTED
from ..models import (
    Finding,
    ScannerCoverage,
    ScannerName,
    Severity,
    make_fingerprint,
    subject_key,
)
from ..registries import NpmRegistry, PackageRecord, PyPiRegistry, RegistryUnavailable

VERY_NEW_DAYS = 30
# Chosen by measuring real names: 0.82 catches single-character typos such as
# "lodahs" for "lodash" (0.833) while leaving legitimate neighbours such as
# "requests-oauthlib" and "react-router" unflagged.
SIMILARITY_THRESHOLD = 0.82
MIN_SIMILAR_NAME_LENGTH = 4
MAX_SIMILARITY_CANDIDATES = 500

# A short list of widely used names. It is deliberately small: the check is a
# warning, not a claim about the whole registry.
POPULAR_PACKAGES = {
    "npm": (
        "react", "react-dom", "lodash", "axios", "express", "chalk", "commander",
        "debug", "dotenv", "eslint", "jest", "moment", "next", "node-fetch",
        "prettier", "redux", "request", "typescript", "vue", "webpack",
        "body-parser", "cors", "mongoose", "socket.io", "uuid", "zod",
    ),
    "pypi": (
        "requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic",
        "boto3", "click", "jinja2", "pytest", "scipy", "setuptools", "sqlalchemy",
        "urllib3", "pillow", "beautifulsoup4", "cryptography", "pyyaml", "tqdm",
    ),
}

BASIC_AUTH_URL = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


@dataclass
class PackageScanOutcome:
    findings: list[Finding] = field(default_factory=list)
    failed: bool = False
    notes: list[str] = field(default_factory=list)
    # ShipSafe's own one-line reason the scanner could not finish, or None when
    # it did. Never text from the scanned project or from a registry.
    failure_reason: str | None = None
    checked: int = 0
    not_checked: int = 0
    # What was looked up, so a comparison can tell "the dependency was removed"
    # from "the dependency was not looked up this time".
    known_subjects: set[str] = field(default_factory=set)
    checked_subjects: set[str] = field(default_factory=set)
    # Dependencies that were looked up but whose publish dates could not be
    # read, so the "very new" warning could not be evaluated for them.
    dates_unknown: int = 0


def sanitise_snippet(text: str) -> str:
    """Remove credentials from a manifest line before it is shown or stored."""
    return BASIC_AUTH_URL.sub(f"://{REDACTED}@", text.strip())


def scan_packages(
    manifest: ManifestResult,
    npm: NpmRegistry,
    pypi: PyPiRegistry,
    now: datetime | None = None,
    coverage: ScannerCoverage | None = None,
    deadline: float | None = None,
) -> PackageScanOutcome:
    outcome = PackageScanOutcome(notes=list(manifest.notes))
    now = now or datetime.now(timezone.utc)
    # Every dependency in a manifest ShipSafe read is a subject. A manifest
    # ShipSafe could not read has no known subjects at all, which is what makes
    # a vanished finding unconfirmed rather than fixed.
    outcome.known_subjects.update(
        subject_key(dependency.file, dependency.name)
        for dependency in manifest.dependencies
    )
    if coverage is not None:
        coverage.unchecked_files.update(manifest.failed_files)
        coverage.known_subjects.update(outcome.known_subjects)

    for dependency in manifest.dependencies:
        if deadline is not None and time.monotonic() > deadline:
            # The scan ran out of time. What was not looked up is unknown, so
            # the scanner is marked failed rather than reporting a clean result.
            outcome.failed = True
            outcome.failure_reason = (
                "The package check ran out of time before every dependency "
                "was looked up."
            )
            outcome.notes.append(
                "The package check ran out of time, so not every dependency was checked."
            )
            break
        if not dependency.resolvable:
            outcome.not_checked += 1
            outcome.findings.append(
                _finding(
                    dependency,
                    rule="package-not-checked",
                    severity=Severity.LOW,
                    snippet=f"{dependency.name} was not checked: {dependency.skip_reason}.",
                    token=f"not-checked|{dependency.name}",
                )
            )
            continue

        registry = npm if dependency.ecosystem == "npm" else pypi
        try:
            record = registry.lookup(dependency.name, dependency.pinned_version)
        except RegistryUnavailable:
            # A registry that did not answer is a failed scanner, never a
            # missing package and never a clean result.
            outcome.failed = True
            outcome.failure_reason = (
                f"The {dependency.ecosystem} registry could not be reached."
            )
            outcome.notes.append(
                f"The {dependency.ecosystem} registry could not be reached, "
                "so its packages were not checked."
            )
            continue

        outcome.checked += 1
        outcome.checked_subjects.add(subject_key(dependency.file, dependency.name))
        outcome.findings.extend(_findings_for(dependency, record, now))
        if record.found and not record.details_known:
            # The registry answered, but the publish dates could not be read.
            # The age check is a warning only, so this does not fail the
            # scanner; it is stated so the report does not imply it ran.
            outcome.dates_unknown += 1

    if coverage is not None:
        coverage.checked_subjects.update(outcome.checked_subjects)

    if outcome.dates_unknown:
        outcome.notes.append(
            f"{outcome.dates_unknown} dependencies were found on the registry "
            "but their publish dates could not be read, so the age check did "
            "not run for them."
        )

    return outcome


def _findings_for(
    dependency: Dependency, record: PackageRecord, now: datetime
) -> list[Finding]:
    findings: list[Finding] = []
    if not record.found:
        findings.append(
            _finding(
                dependency,
                rule="package-not-found",
                severity=Severity.HIGH,
                snippet=(
                    f"{dependency.name} was not found on the public "
                    f"{'npm' if dependency.ecosystem == 'npm' else 'PyPI'} registry. "
                    "It may be private, or the name may be wrong."
                ),
                token=f"not-found|{dependency.name}",
            )
        )
        return findings

    if record.version_exists is False:
        findings.append(
            _finding(
                dependency,
                rule="package-version-not-found",
                severity=Severity.MEDIUM,
                snippet=(
                    f"{dependency.name} {dependency.pinned_version} is not a "
                    "published version on the public registry."
                ),
                token=f"version-missing|{dependency.name}|{dependency.pinned_version}",
            )
        )

    if record.has_install_script:
        findings.append(
            _finding(
                dependency,
                rule="package-install-script",
                severity=Severity.MEDIUM,
                snippet=(
                    f"{dependency.name} runs an install script, which executes "
                    "code on the machine that installs it."
                ),
                token=f"install-script|{dependency.name}",
            )
        )

    published = _parse_time(record.first_published)
    if published is not None and now - published <= timedelta(days=VERY_NEW_DAYS):
        findings.append(
            _finding(
                dependency,
                rule="package-very-new",
                severity=Severity.LOW,
                snippet=(
                    f"{dependency.name} was first published on "
                    f"{published.date().isoformat()}, within the last "
                    f"{VERY_NEW_DAYS} days. This is a warning, not proof of a problem."
                ),
                token=f"very-new|{dependency.name}",
            )
        )

    similar = similar_popular_name(dependency.ecosystem, dependency.name)
    if similar:
        findings.append(
            _finding(
                dependency,
                rule="package-similar-name",
                severity=Severity.LOW,
                snippet=(
                    f"{dependency.name} looks like the popular package {similar}. "
                    "This is a warning, not proof of a problem."
                ),
                token=f"similar-name|{dependency.name}",
            )
        )
    return findings


def similar_popular_name(ecosystem: str, name: str) -> str | None:
    """Return the popular package this name closely resembles, if any."""
    lowered = name.lower()
    if len(lowered) < MIN_SIMILAR_NAME_LENGTH:
        return None
    candidates = POPULAR_PACKAGES.get(ecosystem, ())
    for popular in candidates[:MAX_SIMILARITY_CANDIDATES]:
        if popular == lowered:
            return None
        ratio = difflib.SequenceMatcher(None, lowered, popular).ratio()
        if ratio >= SIMILARITY_THRESHOLD:
            return popular
    return None


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _finding(
    dependency: Dependency,
    rule: str,
    severity: Severity,
    snippet: str,
    token: str,
) -> Finding:
    return Finding(
        scanner=ScannerName.PACKAGES,
        rule=rule,
        severity=severity,
        file=dependency.file,
        line=dependency.line,
        masked_snippet=sanitise_snippet(dependency.raw_line) + " — " + snippet,
        fingerprint=make_fingerprint(
            ScannerName.PACKAGES, rule, dependency.file, token
        ),
        # The dependency this is about, so a comparison can tell "removed from
        # the manifest" from "not looked up this time".
        subject=dependency.name,
    )
