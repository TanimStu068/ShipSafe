"""Vulnerability scanner: published advisories for pinned versions, via OSV.

Blueprint section 3. Only dependencies with an exact pinned version are
queried, because OSV matches a package at a specific version. A dependency
with a range such as `^1.2.3` or `>=2` is listed as not checked rather than
guessed at, and an OSV failure is reported as a failed scanner.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..manifests import Dependency, ManifestResult
from ..models import Finding, ScannerName, Severity, make_fingerprint
from ..registries import Advisory, OsvClient, RegistryUnavailable
from .packages import sanitise_snippet

OSV_QUERY_BATCH_SIZE = 100
MAX_ADVISORIES_PER_PACKAGE = 25
MAX_ADVISORY_LOOKUPS = 300

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


@dataclass
class VulnerabilityScanOutcome:
    findings: list[Finding] = field(default_factory=list)
    failed: bool = False
    notes: list[str] = field(default_factory=list)
    queried: int = 0
    not_queried: int = 0


def scan_vulnerabilities(
    manifest: ManifestResult, osv: OsvClient
) -> VulnerabilityScanOutcome:
    outcome = VulnerabilityScanOutcome()

    resolvable = [item for item in manifest.dependencies if item.resolvable]
    pinned = [item for item in resolvable if item.pinned_version]
    outcome.not_queried = len(resolvable) - len(pinned)
    if outcome.not_queried:
        outcome.notes.append(
            f"{outcome.not_queried} dependencies use a version range, so no "
            "advisory lookup was possible for them."
        )
    if not pinned:
        return outcome

    identifiers_by_dependency: dict[int, list[str]] = {}
    for start in range(0, len(pinned), OSV_QUERY_BATCH_SIZE):
        chunk = pinned[start : start + OSV_QUERY_BATCH_SIZE]
        queries = [
            {
                "package": {
                    "name": item.name,
                    "ecosystem": item.osv_ecosystem,
                },
                "version": item.pinned_version,
            }
            for item in chunk
        ]
        try:
            results = osv.query_batch(queries)
        except RegistryUnavailable:
            outcome.failed = True
            outcome.notes.append(
                "The OSV advisory service could not be reached, so known "
                "vulnerabilities were not checked."
            )
            return outcome
        outcome.queried += len(chunk)
        for offset, identifiers in enumerate(results):
            identifiers_by_dependency[start + offset] = identifiers[:MAX_ADVISORIES_PER_PACKAGE]

    lookups = 0
    for index, identifiers in identifiers_by_dependency.items():
        if not identifiers:
            continue
        dependency = pinned[index]
        for identifier in identifiers:
            if lookups >= MAX_ADVISORY_LOOKUPS:
                outcome.notes.append(
                    "Too many advisories to describe; the remaining ones were counted but not listed."
                )
                break
            try:
                advisory = osv.advisory(identifier)
            except RegistryUnavailable:
                outcome.failed = True
                outcome.notes.append(
                    "The OSV advisory service could not be reached, so known "
                    "vulnerabilities were not checked."
                )
                return outcome
            lookups += 1
            outcome.findings.append(_finding(dependency, advisory))

    return outcome


def _finding(dependency: Dependency, advisory: Advisory) -> Finding:
    severity = SEVERITY_MAP.get(advisory.severity, Severity.MEDIUM)
    described = advisory.summary or "No summary was published for this advisory."
    source = (
        f" Severity taken from the {advisory.severity_source}."
        if advisory.severity_source != "not published"
        else " No severity was published for this advisory, so it is treated as medium."
    )
    return Finding(
        scanner=ScannerName.VULNERABILITIES,
        rule="known-vulnerability",
        severity=severity,
        file=dependency.file,
        line=dependency.line,
        masked_snippet=(
            f"{sanitise_snippet(dependency.raw_line)} — {advisory.identifier}: "
            f"{described}{source}"
        ),
        fingerprint=make_fingerprint(
            ScannerName.VULNERABILITIES,
            "known-vulnerability",
            dependency.file,
            f"{dependency.name}|{advisory.identifier}",
        ),
    )
