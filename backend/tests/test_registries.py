"""Tests for the registry clients, using recorded responses only.

The recorded fixtures are trimmed copies of real answers from
registry.npmjs.org, pypi.org and api.osv.dev. The shapes were checked against
the official documentation:
- npm: GET https://registry.npmjs.org/:package, abbreviated document via the
  `Accept: application/vnd.npm.install-v1+json` header; `time` exists only in
  the full document; an unknown package answers 404 with `{"error":"Not found"}`.
- PyPI: GET https://pypi.org/pypi/<project>/json with `info` and `releases`;
  an unknown project answers 404.
- OSV: POST /v1/querybatch returns `results` in the input order with only `id`
  and `modified`; GET /v1/vulns/{id} returns the full record.
"""

from __future__ import annotations

import pytest

from app.registries import (
    Advisory,
    NpmRegistry,
    OsvClient,
    PackageRecord,
    PyPiRegistry,
    RegistryUnavailable,
    ResponseTooLarge,
    TimedCache,
    UrllibTransport,
    advisory_severity,
    cvss3_base_score,
)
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


# --- npm -------------------------------------------------------------------


def test_npm_found_package_is_read_from_the_recorded_document() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    registry = NpmRegistry(transport=transport, cache=TimedCache())
    record = registry.lookup("left-pad", "1.3.0")
    assert record.found is True
    assert record.latest_version == "1.3.0"
    assert record.version_exists is True
    assert record.first_published == "2014-03-14T09:09:20.762Z"
    assert record.resolved_published == "2018-04-09T01:10:45.796Z"
    assert record.has_install_script is False


def test_npm_asks_for_the_abbreviated_document_first() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad")
    first = transport.calls[0]
    assert first["headers"]["Accept"] == "application/vnd.npm.install-v1+json"
    assert first["timeout"] > 0


def test_npm_scoped_name_keeps_its_scope_and_encodes_the_slash() -> None:
    # The registry accepts both forms; encoding the slash stops a name from
    # ever adding a path segment.
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    NpmRegistry(transport=transport, cache=TimedCache()).lookup("@babel/core")
    assert transport.urls()[0] == "https://registry.npmjs.org/@babel%2Fcore"


def test_npm_unknown_package_is_not_found() -> None:
    transport = RecordingTransport(not_found_route())
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("nope")
    assert record.found is False
    assert record.version_exists is None


def test_npm_unknown_version_of_a_known_package() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad", "9.9.9")
    assert record.found is True
    assert record.version_exists is False


def test_npm_install_script_is_detected() -> None:
    abbreviated = {
        "name": "thing",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"name": "thing", "version": "1.0.0", "hasInstallScript": True}},
    }
    transport = RecordingTransport(npm_routes(abbreviated, {"time": {"created": "2020-01-01T00:00:00Z"}}))
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("thing", "1.0.0")
    assert record.has_install_script is True


def test_npm_missing_time_document_leaves_dates_unknown() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, None))
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad", "1.3.0")
    assert record.found is True
    assert record.first_published is None
    assert record.details_known is False


def test_npm_unexpected_shape_is_unavailable() -> None:
    transport = RecordingTransport({"registry.npmjs.org": (200, ["not", "a", "dict"])})
    with pytest.raises(RegistryUnavailable):
        NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad")


def test_npm_network_failure_is_unavailable_not_not_found() -> None:
    transport = RecordingTransport(unavailable_route())
    with pytest.raises(RegistryUnavailable):
        NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad")


def test_npm_server_error_is_unavailable() -> None:
    transport = RecordingTransport({"registry.npmjs.org": RegistryUnavailable("status 500")})
    with pytest.raises(RegistryUnavailable):
        NpmRegistry(transport=transport, cache=TimedCache()).lookup("left-pad")


# --- PyPI ------------------------------------------------------------------


def test_pypi_found_package_is_read_from_the_recorded_document() -> None:
    transport = RecordingTransport(pypi_routes(PYPI_REQUESTS))
    record = PyPiRegistry(transport=transport, cache=TimedCache()).lookup("requests", "2.31.0")
    assert record.found is True
    assert record.latest_version == "2.34.2"
    assert record.version_exists is True
    assert record.first_published == "2018-10-18T15:46:10.776819Z"
    assert record.resolved_published == "2023-05-22T15:12:42.313790Z"


def test_pypi_url_uses_the_json_endpoint() -> None:
    transport = RecordingTransport(pypi_routes(PYPI_REQUESTS))
    PyPiRegistry(transport=transport, cache=TimedCache()).lookup("requests")
    assert transport.urls()[0] == "https://pypi.org/pypi/requests/json"
    assert transport.calls[0]["timeout"] > 0


def test_pypi_unknown_package_is_not_found() -> None:
    transport = RecordingTransport(not_found_route())
    record = PyPiRegistry(transport=transport, cache=TimedCache()).lookup("nope")
    assert record.found is False


def test_pypi_unknown_version_of_a_known_package() -> None:
    transport = RecordingTransport(pypi_routes(PYPI_REQUESTS))
    record = PyPiRegistry(transport=transport, cache=TimedCache()).lookup("requests", "9.9.9")
    assert record.found is True
    assert record.version_exists is False


def test_pypi_network_failure_is_unavailable() -> None:
    transport = RecordingTransport(unavailable_route())
    with pytest.raises(RegistryUnavailable):
        PyPiRegistry(transport=transport, cache=TimedCache()).lookup("requests")


def test_pypi_unexpected_shape_is_unavailable() -> None:
    transport = RecordingTransport({"pypi.org": (200, "a string")})
    with pytest.raises(RegistryUnavailable):
        PyPiRegistry(transport=transport, cache=TimedCache()).lookup("requests")


def test_pypi_release_without_files_has_no_upload_time() -> None:
    document = {"info": {"name": "x", "version": "1.0"}, "releases": {"1.0": []}}
    transport = RecordingTransport(pypi_routes(document))
    record = PyPiRegistry(transport=transport, cache=TimedCache()).lookup("x", "1.0")
    assert record.found is True
    assert record.first_published is None
    assert record.version_exists is True


# --- Caching ---------------------------------------------------------------


def test_second_lookup_is_served_from_the_cache() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    cache = TimedCache()
    registry = NpmRegistry(transport=transport, cache=cache)
    registry.lookup("left-pad", "1.3.0")
    calls_after_first = len(transport.calls)
    registry.lookup("left-pad", "1.3.0")
    assert len(transport.calls) == calls_after_first
    assert cache.hits == 1


def test_cache_keys_include_the_version() -> None:
    transport = RecordingTransport(npm_routes(NPM_ABBREVIATED, NPM_TIME))
    registry = NpmRegistry(transport=transport, cache=TimedCache())
    registry.lookup("left-pad", "1.3.0")
    registry.lookup("left-pad", "1.2.0")
    assert registry.lookup("left-pad", "1.2.0").version_exists is True


def test_cache_entry_expires() -> None:
    cache = TimedCache(ttl_seconds=10)
    cache.set("k", "v", now=0.0)
    assert cache.get("k", now=5.0) == (True, "v")
    assert cache.get("k", now=10.0) == (False, None)
    assert cache.get("k", now=11.0) == (False, None)


def test_cache_evicts_the_oldest_entry() -> None:
    cache = TimedCache(max_entries=2)
    cache.set("a", 1, now=0.0)
    cache.set("b", 2, now=0.0)
    cache.set("c", 3, now=0.0)
    assert cache.get("a", now=0.0) == (False, None)
    assert cache.get("b", now=0.0) == (True, 2)
    assert cache.get("c", now=0.0) == (True, 3)


def test_cache_can_be_cleared() -> None:
    cache = TimedCache()
    cache.set("a", 1)
    cache.clear()
    assert cache.get("a") == (False, None)


def test_a_failed_lookup_is_not_cached() -> None:
    transport = RecordingTransport(unavailable_route())
    registry = NpmRegistry(transport=transport, cache=TimedCache())
    with pytest.raises(RegistryUnavailable):
        registry.lookup("left-pad")
    with pytest.raises(RegistryUnavailable):
        registry.lookup("left-pad")
    assert len(transport.calls) == 2


# --- OSV -------------------------------------------------------------------


def test_osv_batch_preserves_input_order() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_BATCH)})
    client = OsvClient(transport=transport, cache=TimedCache())
    results = client.query_batch(
        [
            {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"},
            {"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.3.0"},
        ]
    )
    assert results[0] == ["GHSA-462w-v97r-4m45", "GHSA-8r7q-cvjq-x353"]
    assert results[1] == []


def test_osv_batch_sends_name_ecosystem_and_version() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_BATCH)})
    OsvClient(transport=transport, cache=TimedCache()).query_batch(
        [
            {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"},
            {"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.3.0"},
        ]
    )
    call = transport.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://api.osv.dev/v1/querybatch"
    assert call["payload"]["queries"][0] == {
        "package": {"name": "jinja2", "ecosystem": "PyPI"},
        "version": "2.4.1",
    }
    assert call["payload"]["queries"][1]["package"]["ecosystem"] == "npm"
    assert call["timeout"] > 0


def test_osv_batch_with_no_queries_makes_no_request() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_BATCH)})
    assert OsvClient(transport=transport, cache=TimedCache()).query_batch([]) == []
    assert transport.calls == []


def test_osv_batch_follows_a_pagination_token() -> None:
    pages = [
        {"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "TOKEN"}]},
        {"results": [{"vulns": [{"id": "GHSA-2"}]}]},
    ]
    sent: list[dict] = []

    def answer(url, headers):
        return 200, pages[len(sent) - 1]

    class Paged(RecordingTransport):
        def post_json(self, url, payload, timeout=8.0):
            sent.append(payload)
            self.calls.append({"method": "POST", "url": url, "payload": payload, "timeout": timeout})
            return answer(url, None)

    transport = Paged({"api.osv.dev": (200, pages[0])})
    client = OsvClient(transport=transport, cache=TimedCache())
    results = client.query_batch(
        [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
    )
    assert results == [["GHSA-1", "GHSA-2"]]
    assert len(sent) == 2
    assert sent[1]["queries"][0]["page_token"] == "TOKEN"


def test_osv_batch_stops_on_a_repeated_token() -> None:
    class Looping(RecordingTransport):
        def post_json(self, url, payload, timeout=8.0):
            self.calls.append({"method": "POST", "url": url, "payload": payload, "timeout": timeout})
            return 200, {"results": [{"vulns": [], "next_page_token": "SAME"}]}

    transport = Looping({"api.osv.dev": (200, {})})
    client = OsvClient(transport=transport, cache=TimedCache())
    results = client.query_batch(
        [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
    )
    assert results == [[]]
    assert len(transport.calls) <= 20


def test_osv_batch_wrong_result_count_is_unavailable() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, {"results": []})})
    with pytest.raises(RegistryUnavailable):
        OsvClient(transport=transport, cache=TimedCache()).query_batch(
            [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
        )


def test_osv_batch_network_failure_is_unavailable() -> None:
    transport = RecordingTransport(unavailable_route())
    with pytest.raises(RegistryUnavailable):
        OsvClient(transport=transport, cache=TimedCache()).query_batch(
            [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
        )


def test_osv_advisory_is_read_from_the_recorded_document() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_DETAIL)})
    advisory = OsvClient(transport=transport, cache=TimedCache()).advisory(
        "GHSA-vqj2-4v8m-8vrq"
    )
    assert isinstance(advisory, Advisory)
    assert advisory.identifier == "GHSA-vqj2-4v8m-8vrq"
    assert advisory.severity == "high"
    assert advisory.severity_source == "advisory label"
    assert "CVE-2022-0736" in advisory.aliases
    assert advisory.reference == "https://osv.dev/vulnerability/GHSA-vqj2-4v8m-8vrq"


def test_osv_advisory_that_is_missing_is_unavailable() -> None:
    transport = RecordingTransport({"api.osv.dev": (404, None)})
    with pytest.raises(RegistryUnavailable):
        OsvClient(transport=transport, cache=TimedCache()).advisory("GHSA-nope")


def test_osv_advisory_is_cached() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_DETAIL)})
    client = OsvClient(transport=transport, cache=TimedCache())
    client.advisory("GHSA-vqj2-4v8m-8vrq")
    client.advisory("GHSA-vqj2-4v8m-8vrq")
    assert len(transport.calls) == 1


def test_osv_identifier_is_url_encoded() -> None:
    transport = RecordingTransport({"api.osv.dev": (200, OSV_DETAIL)})
    OsvClient(transport=transport, cache=TimedCache()).advisory("GHSA/../weird")
    assert "GHSA%2F..%2Fweird" in transport.urls()[0]


# --- Severity --------------------------------------------------------------


def test_advisory_label_wins_over_cvss() -> None:
    document = {
        "database_specific": {"severity": "MODERATE"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }
    assert advisory_severity(document) == ("medium", "advisory label")


def test_cvss_v3_is_used_when_no_label_exists() -> None:
    document = {
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    }
    assert advisory_severity(document) == ("critical", "CVSS v3 base score")


def test_ecosystem_label_is_used_when_no_advisory_label_exists() -> None:
    document = {"affected": [{"ecosystem_specific": {"severity": "HIGH"}}]}
    assert advisory_severity(document) == ("high", "ecosystem label")


def test_unknown_severity_is_reported_as_unknown() -> None:
    assert advisory_severity({"id": "X"}) == ("unknown", "not published")


def test_cvss_v4_only_is_unknown_not_guessed() -> None:
    document = {"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
    assert advisory_severity(document) == ("unknown", "not published")


def test_malformed_severity_entries_are_ignored() -> None:
    document = {"severity": ["nonsense", {"type": "CVSS_V3"}, {"type": "CVSS_V3", "score": 5}]}
    assert advisory_severity(document) == ("unknown", "not published")


# Base scores cross-checked against the published CVSS v3.1 examples and the
# independent `cvss` library.
@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H", 8.2),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
    ],
)
def test_cvss3_base_score_matches_reference_values(vector: str, expected: float) -> None:
    assert cvss3_base_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
        "not a vector",
        "",
    ],
)
def test_cvss3_base_score_rejects_unusable_vectors(vector: str) -> None:
    assert cvss3_base_score(vector) is None


def test_cvss3_no_impact_scores_zero() -> None:
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


# --- Transport -------------------------------------------------------------


def test_transport_caps_the_response_size() -> None:
    from app.registries import MAX_RESPONSE_BYTES

    class FakeResponse:
        status = 200

        def read(self, size):
            return b"x" * size

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    import urllib.request

    original = urllib.request.urlopen
    urllib.request.urlopen = lambda request, timeout=None: FakeResponse()
    try:
        with pytest.raises(ResponseTooLarge):
            UrllibTransport().get_json("https://example.test/", timeout=1.0)
    finally:
        urllib.request.urlopen = original
    assert MAX_RESPONSE_BYTES > 0


# --- npm packages whose document is larger than the response cap ------------


def _oversized_then_small_routes(
    tags: dict[str, object] | None = None,
    version_document: dict[str, object] | None = None,
    version_status: int = 200,
) -> dict[str, object]:
    """Routes where the package document is too large but the small ones answer."""
    tags = tags if tags is not None else {"latest": "2.0.0"}
    version_document = (
        version_document if version_document is not None else {"name": "big", "version": "1.0.0"}
    )

    def answer(url: str, headers: dict[str, str] | None) -> tuple[int, object]:
        if "/dist-tags" in url:
            return 200, tags
        # Any single-version URL answers with the recorded version document, so
        # the same helper covers "the version exists" and "it does not".
        return version_status, version_document

    return {"registry.npmjs.org": answer}


def test_a_document_larger_than_the_cap_is_read_from_the_small_endpoints() -> None:
    class TooLarge(RecordingTransport):
        def get_json(self, url, headers=None, timeout=8.0):
            if "/dist-tags" in url or url.count("/") > 3:
                return super().get_json(url, headers, timeout)
            self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "timeout": timeout})
            raise ResponseTooLarge("the response was larger than the limit")

    transport = TooLarge(_oversized_then_small_routes())
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("big", "1.0.0")

    assert record.found is True
    assert record.latest_version == "2.0.0"
    assert record.version_exists is True
    # The dates live only in the oversized document, so they stay unknown.
    assert record.first_published is None
    assert record.details_known is False


def test_an_oversized_document_still_reports_a_missing_version() -> None:
    class TooLarge(RecordingTransport):
        def get_json(self, url, headers=None, timeout=8.0):
            if "/dist-tags" in url or url.count("/") > 3:
                return super().get_json(url, headers, timeout)
            self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "timeout": timeout})
            raise ResponseTooLarge("the response was larger than the limit")

    transport = TooLarge(_oversized_then_small_routes(version_status=404))
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("big", "9.9.9")
    assert record.found is True
    assert record.version_exists is False


def test_an_oversized_document_still_detects_an_install_script() -> None:
    class TooLarge(RecordingTransport):
        def get_json(self, url, headers=None, timeout=8.0):
            if "/dist-tags" in url or url.count("/") > 3:
                return super().get_json(url, headers, timeout)
            self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "timeout": timeout})
            raise ResponseTooLarge("the response was larger than the limit")

    document = {"name": "big", "version": "1.0.0", "scripts": {"postinstall": "node i.js"}}
    transport = TooLarge(_oversized_then_small_routes(version_document=document))
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("big", "1.0.0")
    assert record.has_install_script is True


def test_an_oversized_document_for_an_unknown_package_is_not_found() -> None:
    class TooLarge(RecordingTransport):
        def get_json(self, url, headers=None, timeout=8.0):
            if "/dist-tags" in url:
                return 404, None
            self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "timeout": timeout})
            raise ResponseTooLarge("the response was larger than the limit")

    transport = TooLarge({"registry.npmjs.org": (404, None)})
    record = NpmRegistry(transport=transport, cache=TimedCache()).lookup("nope")
    assert record.found is False
