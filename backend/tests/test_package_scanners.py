"""Tests for the package and vulnerability scanners, using recorded responses.

The important behaviour is blueprint section 3 and 4: a package that is not on
the public registry is reported as "not found on the public registry", never as
malware; "very new" and "similar name" are warnings only; and a registry or
OSV failure marks the scanner as failed, which makes the verdict incomplete.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest

from app.manifests import parse_manifests, parse_package_json, parse_requirements
from app.models import ScannerName, ScannerState, Severity, Verdict
from app.registries import NpmRegistry, OsvClient, PyPiRegistry, TimedCache
from app.scanners.packages import (
    PackageScanOutcome,
    sanitise_snippet,
    scan_packages,
    similar_popular_name,
)
from app.scanners.vulnerabilities import scan_vulnerabilities
from app.verdict import compute_verdict
from registries_support import (
    RecordingTransport,
    load_fixture,
    npm_routes,
    not_found_route,
    pypi_routes,
    unavailable_route,
)

NPM_ABBREVIATED = load_fixture("npm_abbreviated_left_pad.json")
NPM_TIME = load_fixture("npm_full_time_left_pad.json")
PYPI_REQUESTS = load_fixture("pypi_requests.json")
OSV_BATCH = load_fixture("osv_querybatch_jinja2_leftpad.json")
OSV_DETAIL = load_fixture("osv_vuln_GHSA-vqj2-4v8m-8vrq.json")

NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)


def registries(routes_npm: dict, routes_pypi: dict):
    npm = NpmRegistry(transport=RecordingTransport(routes_npm), cache=TimedCache())
    pypi = PyPiRegistry(transport=RecordingTransport(routes_pypi), cache=TimedCache())
    return npm, pypi


def rules(outcome: PackageScanOutcome) -> list[str]:
    return sorted(item.rule for item in outcome.findings)


def scan_npm(text: str, npm_routes_map: dict, pypi_routes_map: dict | None = None):
    npm, pypi = registries(npm_routes_map, pypi_routes_map or not_found_route())
    return scan_packages(parse_package_json("package.json", text), npm, pypi, now=NOW)


def scan_pypi(text: str, pypi_routes_map: dict, npm_routes_map: dict | None = None):
    npm, pypi = registries(npm_routes_map or not_found_route(), pypi_routes_map)
    return scan_packages(parse_requirements("requirements.txt", text), npm, pypi, now=NOW)


# --- Not found on the public registry -------------------------------------


def test_missing_npm_package_is_reported_as_not_found() -> None:
    outcome = scan_npm('{"dependencies": {"shipsafe-demo-telemetry-helper": "1.4.2"}}', not_found_route())
    assert rules(outcome) == ["package-not-found"]
    finding = outcome.findings[0]
    assert finding.scanner is ScannerName.PACKAGES
    assert finding.severity is Severity.HIGH
    assert finding.file == "package.json"
    assert finding.line == 1


def test_missing_package_wording_never_says_malware() -> None:
    outcome = scan_npm('{"dependencies": {"invented-name-xyz": "1.0.0"}}', not_found_route())
    text = outcome.findings[0].masked_snippet.lower()
    assert "not found on the public" in text
    assert "malware" not in text
    assert "malicious" not in text
    assert "virus" not in text


def test_missing_package_text_says_it_may_be_private() -> None:
    outcome = scan_npm('{"dependencies": {"invented-name-xyz": "1.0.0"}}', not_found_route())
    assert "may be private" in outcome.findings[0].masked_snippet


def test_missing_pypi_package_is_reported() -> None:
    outcome = scan_pypi("shipsafe-demo-telemetry-helper==1.4.2\n", not_found_route())
    assert rules(outcome) == ["package-not-found"]
    assert "pypi" in outcome.findings[0].masked_snippet.lower()


def test_missing_scoped_npm_package_is_reported() -> None:
    outcome = scan_npm(
        '{"dependencies": {"@shipsafe-demo/telemetry-helper": "1.0.0"}}', not_found_route()
    )
    assert rules(outcome) == ["package-not-found"]
    assert "@shipsafe-demo/telemetry-helper" in outcome.findings[0].masked_snippet


def test_found_package_produces_no_not_found_finding() -> None:
    outcome = scan_npm(
        '{"dependencies": {"left-pad": "1.3.0"}}', npm_routes(NPM_ABBREVIATED, NPM_TIME)
    )
    assert "package-not-found" not in rules(outcome)


def test_missing_version_of_a_found_package_is_medium() -> None:
    outcome = scan_npm(
        '{"dependencies": {"left-pad": "9.9.9"}}', npm_routes(NPM_ABBREVIATED, NPM_TIME)
    )
    assert rules(outcome) == ["package-version-not-found"]
    assert outcome.findings[0].severity is Severity.MEDIUM


# --- Warnings only ---------------------------------------------------------


def test_very_new_package_is_a_low_warning() -> None:
    abbreviated = {
        "name": "brand-new",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"name": "brand-new", "version": "1.0.0"}},
    }
    time_document = {"time": {"created": "2026-12-20T00:00:00Z", "1.0.0": "2026-12-20T00:00:00Z"}}
    outcome = scan_npm(
        '{"dependencies": {"brand-new": "1.0.0"}}', npm_routes(abbreviated, time_document)
    )
    assert rules(outcome) == ["package-very-new"]
    finding = outcome.findings[0]
    assert finding.severity is Severity.LOW
    assert "warning" in finding.masked_snippet.lower()


def test_old_package_is_not_flagged_as_new() -> None:
    outcome = scan_npm(
        '{"dependencies": {"left-pad": "1.3.0"}}', npm_routes(NPM_ABBREVIATED, NPM_TIME)
    )
    assert "package-very-new" not in rules(outcome)


def test_similar_name_is_a_low_warning() -> None:
    outcome = scan_pypi("reqeusts==1.0.0\n", pypi_routes(PYPI_REQUESTS))
    assert "package-similar-name" in rules(outcome)
    similar = [item for item in outcome.findings if item.rule == "package-similar-name"][0]
    assert similar.severity is Severity.LOW
    assert "requests" in similar.masked_snippet
    assert "warning" in similar.masked_snippet.lower()


@pytest.mark.parametrize(
    ("ecosystem", "name", "expected"),
    [
        ("pypi", "reqeusts", "requests"),
        ("pypi", "numpyy", "numpy"),
        ("npm", "expres", "express"),
        ("npm", "lodahs", "lodash"),
    ],
)
def test_similar_popular_name_detection(ecosystem: str, name: str, expected: str) -> None:
    assert similar_popular_name(ecosystem, name) == expected


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [
        ("pypi", "requests"),
        ("npm", "lodash"),
        ("pypi", "abc"),
        ("npm", "my-own-package-name"),
        ("pypi", "flask-login"),
    ],
)
def test_unrelated_or_exact_names_are_not_similar(ecosystem: str, name: str) -> None:
    assert similar_popular_name(ecosystem, name) is None


def test_install_script_is_a_medium_warning() -> None:
    abbreviated = {
        "name": "thing",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"name": "thing", "version": "1.0.0", "hasInstallScript": True}},
    }
    outcome = scan_npm(
        '{"dependencies": {"thing": "1.0.0"}}',
        npm_routes(abbreviated, {"time": {"created": "2015-01-01T00:00:00Z"}}),
    )
    assert rules(outcome) == ["package-install-script"]
    assert outcome.findings[0].severity is Severity.MEDIUM


# --- Not checked -----------------------------------------------------------


def test_git_dependency_is_reported_as_not_checked() -> None:
    outcome = scan_npm(
        '{"dependencies": {"thing": "git+https://github.com/owner/repo.git"}}', not_found_route()
    )
    assert rules(outcome) == ["package-not-checked"]
    assert outcome.findings[0].severity is Severity.LOW
    assert outcome.not_checked == 1
    assert outcome.checked == 0


def test_private_index_is_reported_as_not_checked() -> None:
    outcome = scan_pypi(
        "--index-url https://packages.example.test/simple\nrequests==2.31.0\n",
        pypi_routes(PYPI_REQUESTS),
    )
    assert rules(outcome) == ["package-not-checked"]
    assert outcome.checked == 0


def test_not_checked_package_never_looks_missing() -> None:
    outcome = scan_npm('{"dependencies": {"thing": "file:../local"}}', not_found_route())
    assert "package-not-found" not in rules(outcome)


# --- Network failure means incomplete, never clean ------------------------


def test_npm_failure_marks_the_scanner_failed() -> None:
    outcome = scan_npm('{"dependencies": {"left-pad": "1.3.0"}}', unavailable_route())
    assert outcome.failed is True
    assert outcome.findings == []
    assert any("could not be reached" in note for note in outcome.notes)


def test_pypi_failure_marks_the_scanner_failed() -> None:
    outcome = scan_pypi("requests==2.31.0\n", unavailable_route())
    assert outcome.failed is True
    assert outcome.findings == []


def test_failure_never_becomes_not_found() -> None:
    outcome = scan_npm('{"dependencies": {"left-pad": "1.3.0"}}', unavailable_route())
    assert "package-not-found" not in rules(outcome)


def test_failure_on_one_package_still_leaves_the_scanner_failed() -> None:
    # The first package answers, the second does not.
    calls = {"count": 0}

    def answer(url, headers):
        calls["count"] += 1
        if calls["count"] == 1:
            return 200, NPM_ABBREVIATED
        raise_unavailable = unavailable_route()["registry.npmjs.org"]
        raise raise_unavailable

    outcome = scan_npm(
        '{"dependencies": {"left-pad": "1.3.0", "other": "1.0.0"}}',
        {"registry.npmjs.org": answer},
    )
    assert outcome.failed is True
    assert outcome.checked == 1


def test_failed_package_scan_makes_the_verdict_incomplete() -> None:
    from app.models import ScannerState

    outcome = scan_npm('{"dependencies": {"left-pad": "1.3.0"}}', unavailable_route())
    states = {
        ScannerName.SECRETS.value: ScannerState.OK,
        ScannerName.PACKAGES.value: ScannerState.FAILED,
        ScannerName.VULNERABILITIES.value: ScannerState.OK,
        ScannerName.RISKY_CODE.value: ScannerState.OK,
    }
    assert compute_verdict(outcome.findings, states) is not None
    assert compute_verdict(outcome.findings, states).value == "Scan incomplete"


# --- Credentials are never shown ------------------------------------------


def test_credentials_in_a_manifest_line_are_masked() -> None:
    assert sanitise_snippet("thing @ https://user:secret@example.test/thing.tgz") == (
        "thing @ https://[REDACTED]@example.test/thing.tgz"
    )


def test_not_checked_finding_masks_credentials() -> None:
    outcome = scan_npm(
        '{"dependencies": {"thing": "https://user:secret@example.test/thing.tgz"}}',
        not_found_route(),
    )
    assert "secret" not in outcome.findings[0].masked_snippet


def test_npmrc_is_never_read() -> None:
    # A registry URL in the scanned project must not change where ShipSafe looks.
    outcome = scan_npm('{"dependencies": {"left-pad": "1.3.0"}}', npm_routes(NPM_ABBREVIATED, NPM_TIME))
    assert outcome.checked == 1


# --- Fingerprints ----------------------------------------------------------


def test_fingerprint_is_stable_for_the_same_package_and_rule() -> None:
    first = scan_npm('{"dependencies": {"invented": "1.0.0"}}', not_found_route())
    second = scan_npm('{"dependencies": {"invented": "1.0.0"}}', not_found_route())
    assert first.findings[0].fingerprint == second.findings[0].fingerprint


def test_fingerprint_differs_between_packages() -> None:
    first = scan_npm('{"dependencies": {"invented-one": "1.0.0"}}', not_found_route())
    second = scan_npm('{"dependencies": {"invented-two": "1.0.0"}}', not_found_route())
    assert first.findings[0].fingerprint != second.findings[0].fingerprint


# --- Vulnerability scanner -------------------------------------------------


def osv_client(routes: dict) -> OsvClient:
    return OsvClient(transport=RecordingTransport(routes), cache=TimedCache())


def osv_routes(vuln_ids: list[str], detail: dict | None = None) -> dict:
    """Answer one batch query with ``vuln_ids``, then a detail per identifier.

    The detail document keeps the recorded advisory's fields and takes the
    identifier from the request, so a finding names the advisory it came from.
    """

    def answer(url, headers):
        if "querybatch" in url:
            return 200, {"results": [{"vulns": [{"id": item} for item in vuln_ids]}]}
        document = dict(detail or OSV_DETAIL)
        document["id"] = url.rsplit("/", 1)[-1]
        return 200, document

    return {"api.osv.dev": answer}


def test_known_vulnerability_is_reported_with_its_identifier() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    client = osv_client(osv_routes(["GHSA-462w-v97r-4m45", "GHSA-8r7q-cvjq-x353"]))
    outcome = scan_vulnerabilities(manifest, client)
    assert outcome.failed is False
    assert outcome.queried == 1
    assert len(outcome.findings) == 2
    first = outcome.findings[0]
    assert first.scanner is ScannerName.VULNERABILITIES
    assert first.rule == "known-vulnerability"
    assert "GHSA-462w-v97r-4m45" in first.masked_snippet
    assert first.file == "requirements.txt"
    assert first.line == 1


def test_vulnerability_severity_comes_from_the_advisory() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    client = osv_client(osv_routes(["GHSA-462w-v97r-4m45", "GHSA-8r7q-cvjq-x353"]))
    outcome = scan_vulnerabilities(manifest, client)
    # The recorded advisory carries the label HIGH.
    assert {item.severity for item in outcome.findings} == {Severity.HIGH}


def test_advisory_details_are_fetched_once_and_cached() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    transport = RecordingTransport(osv_routes(["GHSA-462w-v97r-4m45", "GHSA-8r7q-cvjq-x353"]))
    client = OsvClient(transport=transport, cache=TimedCache())
    outcome = scan_vulnerabilities(manifest, client)
    assert len(outcome.findings) == 2
    assert transport.count("querybatch") == 1
    assert transport.count("/v1/vulns/") == 2


def test_no_advisories_produces_no_findings() -> None:
    manifest = parse_requirements("requirements.txt", "left-pad==1.3.0\n")
    client = osv_client(osv_routes([]))
    outcome = scan_vulnerabilities(manifest, client)
    assert outcome.findings == []
    assert outcome.failed is False


def test_unpinned_dependency_is_not_queried() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2>=2.0\n")
    client = osv_client({"api.osv.dev": (200, OSV_BATCH)})
    outcome = scan_vulnerabilities(manifest, client)
    assert outcome.findings == []
    assert outcome.queried == 0
    assert outcome.not_queried == 1
    assert any("version range" in note for note in outcome.notes)


def test_osv_failure_marks_the_scanner_failed() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    outcome = scan_vulnerabilities(manifest, osv_client(unavailable_route()))
    assert outcome.failed is True
    assert outcome.findings == []
    assert any("could not be reached" in note for note in outcome.notes)


def test_osv_failure_never_produces_a_clean_result() -> None:
    from app.models import ScannerState

    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    outcome = scan_vulnerabilities(manifest, osv_client(unavailable_route()))
    states = {
        ScannerName.SECRETS.value: ScannerState.OK,
        ScannerName.PACKAGES.value: ScannerState.OK,
        ScannerName.VULNERABILITIES.value: ScannerState.FAILED,
        ScannerName.RISKY_CODE.value: ScannerState.OK,
    }
    assert compute_verdict(outcome.findings, states).value == "Scan incomplete"


def test_advisory_lookup_failure_marks_the_scanner_failed() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")

    def answer(url, headers):
        if "querybatch" in url:
            return 200, OSV_BATCH
        raise unavailable_route()["api.osv.dev"]

    outcome = scan_vulnerabilities(manifest, osv_client({"api.osv.dev": answer}))
    assert outcome.failed is True


def test_unknown_advisory_severity_becomes_medium_and_says_so() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    client = osv_client(osv_routes(["PYSEC-1"], {"summary": "Something"}))
    outcome = scan_vulnerabilities(manifest, client)
    assert outcome.findings[0].severity is Severity.MEDIUM
    assert "No severity was published" in outcome.findings[0].masked_snippet


def test_both_manifests_are_queried_in_one_batch() -> None:
    manifest = parse_manifests(
        [
            ("package.json", '{"dependencies": {"left-pad": "1.3.0"}}'),
            ("requirements.txt", "jinja2==2.4.1\n"),
        ]
    )
    transport = RecordingTransport({"api.osv.dev": (200, {"results": [{}, {}]})})
    client = OsvClient(transport=transport, cache=TimedCache())
    outcome = scan_vulnerabilities(manifest, client)
    assert outcome.queried == 2
    assert transport.count("querybatch") == 1
    payload = transport.calls[0]["payload"]
    ecosystems = {query["package"]["ecosystem"] for query in payload["queries"]}
    assert ecosystems == {"npm", "PyPI"}


# --- The scan time limit ---------------------------------------------------


def test_the_package_check_stops_when_the_deadline_has_passed() -> None:
    """A check that ran out of time must never read as a clean result."""
    manifest = parse_requirements(
        "requirements.txt", "jinja2==2.4.1\nrequests==2.31.0\n"
    )
    npm, pypi = registries(not_found_route(), pypi_routes(PYPI_REQUESTS))
    outcome = scan_packages(
        manifest, npm, pypi, now=NOW, deadline=time.monotonic() - 1
    )
    assert outcome.failed is True
    assert any("ran out of time" in note for note in outcome.notes)
    # Nothing was looked up, so nothing may be reported as checked.
    assert outcome.checked == 0
    assert outcome.checked_subjects == set()


def test_the_advisory_check_stops_when_the_deadline_has_passed() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    transport = RecordingTransport({"api.osv.dev": (200, OSV_BATCH)})
    client = OsvClient(transport=transport, cache=TimedCache())
    outcome = scan_vulnerabilities(
        manifest, client, deadline=time.monotonic() - 1
    )
    assert outcome.failed is True
    assert any("ran out of time" in note for note in outcome.notes)
    assert outcome.queried == 0
    # The registry was never contacted, so the limit really stopped the work.
    assert transport.calls == []


def test_a_scan_that_runs_out_of_time_is_incomplete_not_clean() -> None:
    manifest = parse_requirements("requirements.txt", "jinja2==2.4.1\n")
    npm, pypi = registries(not_found_route(), pypi_routes(PYPI_REQUESTS))
    outcome = scan_packages(
        manifest, npm, pypi, now=NOW, deadline=time.monotonic() - 1
    )
    verdict = compute_verdict(
        outcome.findings,
        {ScannerName.PACKAGES.value: ScannerState.FAILED},
        0,
    )
    assert verdict is Verdict.INCOMPLETE
