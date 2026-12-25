"""HTTP access to the npm registry, PyPI and OSV.

Design rules from blueprint sections 3 and 8:
- Every request has a timeout.
- Every answer is cached, so a rescan of the same project does not hit the
  network again.
- A network failure is reported as "unknown", never as "not found". The
  scanners turn any unknown into "Scan incomplete".
- Only the public registries are contacted. No registry URL, token or
  configuration is taken from the scanned project.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Protocol

logger = logging.getLogger("shipsafe.registries")

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_REGISTRY = "https://pypi.org"
OSV_API = "https://api.osv.dev"

NPM_ABBREVIATED_ACCEPT = "application/vnd.npm.install-v1+json"
USER_AGENT = "ShipSafe/0.1 (+https://github.com/TanimStu068/ShipSafe)"

DEFAULT_TIMEOUT_SECONDS = 8.0
DEFAULT_CACHE_TTL_SECONDS = 60 * 60
DEFAULT_CACHE_ENTRIES = 5000
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class RegistryUnavailable(Exception):
    """The registry could not be reached or answered in a usable way."""


class ResponseTooLarge(RegistryUnavailable):
    """The registry answered with more data than ShipSafe will hold in memory."""


class JsonTransport(Protocol):
    """The small HTTP surface the clients need, so tests can supply a recorder."""

    def get_json(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 8.0
    ) -> tuple[int, Any]: ...

    def post_json(
        self, url: str, payload: dict[str, Any], timeout: float = 8.0
    ) -> tuple[int, Any]: ...


class UrllibTransport:
    """Real HTTP using the standard library, with a hard response size cap."""

    def get_json(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 8.0
    ) -> tuple[int, Any]:
        request = urllib.request.Request(url, method="GET")
        request.add_header("User-Agent", USER_AGENT)
        request.add_header("Accept", "application/json")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        return self._send(request, timeout)

    def post_json(
        self, url: str, payload: dict[str, Any], timeout: float = 8.0
    ) -> tuple[int, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("User-Agent", USER_AGENT)
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json")
        return self._send(request, timeout)

    @staticmethod
    def _send(request: urllib.request.Request, timeout: float) -> tuple[int, Any]:
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                status = response.status
        except urllib.error.HTTPError as error:
            # A 404 is a real answer from the registry, not a transport failure.
            raw = error.read(MAX_RESPONSE_BYTES + 1)
            status = error.code
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise RegistryUnavailable("the request failed") from error
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ResponseTooLarge("the response was larger than the limit")
        if status == 404:
            return 404, None
        if status >= 400:
            raise RegistryUnavailable(f"the registry answered with status {status}")
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RegistryUnavailable("the response was not valid JSON") from error


class TimedCache:
    """Small thread-safe cache with a time-to-live and a size cap."""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        max_entries: int = DEFAULT_CACHE_ENTRIES,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str, now: float | None = None) -> tuple[bool, Any]:
        now = time.monotonic() if now is None else now
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return False, None
            stored_at, value = entry
            if now - stored_at >= self._ttl:
                del self._entries[key]
                self.misses += 1
                return False, None
            self._entries.move_to_end(key)
            self.hits += 1
            return True, value

    def set(self, key: str, value: Any, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._entries[key] = (now, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


@dataclass(frozen=True)
class PackageRecord:
    """What a registry told us about one package name."""

    ecosystem: str
    name: str
    found: bool
    latest_version: str | None = None
    first_published: str | None = None
    resolved_published: str | None = None
    has_install_script: bool = False
    version_exists: bool | None = None
    details_known: bool = True


@dataclass
class RegistryClient:
    """Shared behaviour for the npm and PyPI clients."""

    transport: JsonTransport = field(default_factory=UrllibTransport)
    cache: TimedCache = field(default_factory=TimedCache)
    timeout: float = DEFAULT_TIMEOUT_SECONDS

    def _fetch(self, url: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
        return self.transport.get_json(url, headers=headers, timeout=self.timeout)


class NpmRegistry(RegistryClient):
    def document(self, name: str) -> Any:
        """The full metadata document for one npm package name.

        Used by ``shipsafe add`` to read the dependencies declared by an exact
        version. The abbreviated document is not enough for that.
        """
        key = f"npm-document|{name}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        url = f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}"
        status, document = self._fetch(url)
        if status == 404:
            raise RegistryUnavailable("the npm registry does not have that package")
        if not isinstance(document, dict):
            raise RegistryUnavailable("the npm registry answered with an unexpected shape")
        self.cache.set(key, document)
        return document

    def lookup(self, name: str, version: str | None = None) -> PackageRecord:
        key = f"npm|{name}|{version or ''}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        record = self._lookup_uncached(name, version)
        self.cache.set(key, record)
        return record

    def _lookup_uncached(self, name: str, version: str | None) -> PackageRecord:
        url = f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}"
        try:
            status, document = self._fetch(
                url, headers={"Accept": NPM_ABBREVIATED_ACCEPT}
            )
        except ResponseTooLarge:
            # A package with thousands of releases answers with a document far
            # larger than ShipSafe will hold in memory. That is not a registry
            # failure: the same facts are available from two small endpoints,
            # so the lookup continues there instead of failing the scanner.
            return self._lookup_from_small_documents(name, version)
        if status == 404:
            return PackageRecord(ecosystem="npm", name=name, found=False)
        if not isinstance(document, dict):
            raise RegistryUnavailable("the npm registry answered with an unexpected shape")

        versions = document.get("versions")
        versions = versions if isinstance(versions, dict) else {}
        dist_tags = document.get("dist-tags")
        latest = dist_tags.get("latest") if isinstance(dist_tags, dict) else None
        resolved = version if version in versions else latest
        version_object = versions.get(resolved) if isinstance(resolved, str) else None
        has_install_script = bool(
            isinstance(version_object, dict) and version_object.get("hasInstallScript")
        )

        first_published, resolved_published = self._publish_times(name, resolved)
        return PackageRecord(
            ecosystem="npm",
            name=name,
            found=True,
            latest_version=latest if isinstance(latest, str) else None,
            first_published=first_published,
            resolved_published=resolved_published,
            has_install_script=has_install_script,
            version_exists=(version in versions) if version else None,
            details_known=first_published is not None,
        )

    def _lookup_from_small_documents(
        self, name: str, version: str | None
    ) -> PackageRecord:
        """Answer one lookup from the dist-tags and single-version endpoints.

        Used when the package document is too large to read. The two endpoints
        answer the same questions the big document does - does the package
        exist, what is the latest release, does this version exist, does it run
        an install script - in a few kilobytes each.

        Publish dates are not available here, so they stay unknown and
        ``details_known`` is False. The package scanner then reports that the
        age check could not run rather than implying the package is old.
        """
        encoded = urllib.parse.quote(name, safe="@")
        status, tags = self._fetch(f"{NPM_REGISTRY}/-/package/{encoded}/dist-tags")
        if status == 404:
            return PackageRecord(ecosystem="npm", name=name, found=False)
        if not isinstance(tags, dict):
            raise RegistryUnavailable("the npm registry answered with an unexpected shape")
        latest = tags.get("latest")
        latest = latest if isinstance(latest, str) else None

        version_exists: bool | None = None
        resolved = latest
        if version:
            status, _ = self._fetch(
                f"{NPM_REGISTRY}/{encoded}/{urllib.parse.quote(version, safe='')}"
            )
            if status == 404:
                version_exists = False
                # The same fallback the large document path uses: an unknown
                # version is reported against the latest release.
                resolved = latest
            else:
                version_exists = True
                resolved = version

        has_install_script = False
        if isinstance(resolved, str):
            status, document = self._fetch(
                f"{NPM_REGISTRY}/{encoded}/{urllib.parse.quote(resolved, safe='')}"
            )
            if isinstance(document, dict):
                has_install_script = _runs_an_install_script(document)

        return PackageRecord(
            ecosystem="npm",
            name=name,
            found=True,
            latest_version=latest,
            first_published=None,
            resolved_published=None,
            has_install_script=has_install_script,
            version_exists=version_exists,
            details_known=False,
        )

    def _publish_times(self, name: str, resolved: str | None) -> tuple[str | None, str | None]:
        """Publish dates come from the full metadata document.

        The abbreviated document has no `time` field. The full document can be
        very large, so a response over the size cap leaves the dates unknown
        rather than failing the whole lookup.
        """
        key = f"npm-time|{name}"
        hit, cached = self.cache.get(key)
        if hit:
            times = cached
        else:
            url = f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}"
            try:
                _, document = self._fetch(url)
            except RegistryUnavailable:
                return None, None
            times = document.get("time") if isinstance(document, dict) else None
            times = times if isinstance(times, dict) else {}
            self.cache.set(key, times)
        created = times.get("created")
        resolved_time = times.get(resolved) if isinstance(resolved, str) else None
        return (
            created if isinstance(created, str) else None,
            resolved_time if isinstance(resolved_time, str) else None,
        )


class PyPiRegistry(RegistryClient):
    def document(self, name: str, version: str | None = None) -> Any:
        """The full JSON document for one PyPI package, optionally at a version.

        ``requires_dist`` lives in ``info``, and ``info`` describes one version,
        so a pinned version is asked for by version. Without a version PyPI
        answers for the latest release.
        """
        key = f"pypi-document|{name}|{version or ''}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        quoted = urllib.parse.quote(name, safe="")
        if version:
            url = f"{PYPI_REGISTRY}/pypi/{quoted}/{urllib.parse.quote(version, safe='')}/json"
        else:
            url = f"{PYPI_REGISTRY}/pypi/{quoted}/json"
        status, document = self._fetch(url)
        if status == 404:
            raise RegistryUnavailable("PyPI does not have that package")
        if not isinstance(document, dict):
            raise RegistryUnavailable("PyPI answered with an unexpected shape")
        self.cache.set(key, document)
        return document

    def lookup(self, name: str, version: str | None = None) -> PackageRecord:
        key = f"pypi|{name}|{version or ''}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        record = self._lookup_uncached(name, version)
        self.cache.set(key, record)
        return record

    def _lookup_uncached(self, name: str, version: str | None) -> PackageRecord:
        url = f"{PYPI_REGISTRY}/pypi/{urllib.parse.quote(name, safe='')}/json"
        status, document = self._fetch(url)
        if status == 404:
            return PackageRecord(ecosystem="pypi", name=name, found=False)
        if not isinstance(document, dict):
            raise RegistryUnavailable("PyPI answered with an unexpected shape")

        info = document.get("info")
        info = info if isinstance(info, dict) else {}
        releases = document.get("releases")
        releases = releases if isinstance(releases, dict) else {}
        latest = info.get("version")
        latest = latest if isinstance(latest, str) else None

        first_published = _earliest_upload(releases)
        resolved_published = None
        version_exists = None
        if version:
            version_exists = version in releases
            resolved_published = _earliest_upload({version: releases.get(version, [])})
        return PackageRecord(
            ecosystem="pypi",
            name=name,
            found=True,
            latest_version=latest,
            first_published=first_published,
            resolved_published=resolved_published,
            has_install_script=False,
            version_exists=version_exists,
            details_known=first_published is not None,
        )


def _earliest_upload(releases: dict[str, Any]) -> str | None:
    """The oldest upload time across the files of the given releases."""
    earliest: str | None = None
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for entry in files:
            if not isinstance(entry, dict):
                continue
            stamp = entry.get("upload_time_iso_8601") or entry.get("upload_time")
            if isinstance(stamp, str) and (earliest is None or stamp < earliest):
                earliest = stamp
    return earliest


@dataclass(frozen=True)
class Advisory:
    """One vulnerability record, reduced to the fields ShipSafe reports."""

    identifier: str
    summary: str
    severity: str
    severity_source: str
    aliases: tuple[str, ...] = ()
    reference: str | None = None


class OsvClient(RegistryClient):
    """OSV lookups: batch query for identifiers, then details per identifier."""

    def query_batch(self, queries: list[dict[str, Any]]) -> list[list[str]]:
        """Return the advisory identifiers for each query, in the same order."""
        if not queries:
            return []
        key = "osv-batch|" + json.dumps(queries, sort_keys=True)
        hit, cached = self.cache.get(key)
        if hit:
            return cached

        identifiers: list[list[str]] = [[] for _ in queries]
        pending = list(range(len(queries)))
        page_tokens: dict[int, str] = {}
        for _ in range(20):  # bounded pagination
            payload = {
                "queries": [
                    _with_page_token(queries[index], page_tokens.get(index))
                    for index in pending
                ]
            }
            try:
                _, document = self.transport.post_json(
                    f"{OSV_API}/v1/querybatch", payload, timeout=self.timeout
                )
            except RegistryUnavailable:
                raise
            results = document.get("results") if isinstance(document, dict) else None
            if not isinstance(results, list) or len(results) != len(pending):
                raise RegistryUnavailable("OSV answered with an unexpected shape")

            next_pending: list[int] = []
            next_tokens: dict[int, str] = {}
            for position, result in zip(pending, results):
                if not isinstance(result, dict):
                    raise RegistryUnavailable("OSV answered with an unexpected shape")
                for entry in result.get("vulns") or []:
                    if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                        identifiers[position].append(entry["id"])
                token = result.get("next_page_token")
                if isinstance(token, str) and token:
                    next_pending.append(position)
                    next_tokens[position] = token
            if not next_pending:
                break
            pending = next_pending
            page_tokens = next_tokens

        self.cache.set(key, identifiers)
        return identifiers

    def advisory_document(self, identifier: str) -> Any:
        """The raw OSV record for one advisory.

        ``advisory()`` reduces a record to the fields the scanner reports.
        ``shipsafe add`` needs the affected ranges as well, to say which version
        fixes the problem.
        """
        key = f"osv-vuln-document|{identifier}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        status, document = self._fetch(
            f"{OSV_API}/v1/vulns/{urllib.parse.quote(identifier, safe='')}"
        )
        if status == 404 or not isinstance(document, dict):
            raise RegistryUnavailable("OSV did not return that advisory")
        self.cache.set(key, document)
        return document

    def advisory(self, identifier: str) -> Advisory:
        key = f"osv-vuln|{identifier}"
        hit, cached = self.cache.get(key)
        if hit:
            return cached
        status, document = self._fetch(
            f"{OSV_API}/v1/vulns/{urllib.parse.quote(identifier, safe='')}"
        )
        if status == 404 or not isinstance(document, dict):
            raise RegistryUnavailable("OSV did not return that advisory")
        advisory = _advisory_from_document(document)
        self.cache.set(key, advisory)
        return advisory


def _with_page_token(query: dict[str, Any], token: str | None) -> dict[str, Any]:
    if not token:
        return query
    updated = dict(query)
    updated["page_token"] = token
    return updated


def _advisory_from_document(document: dict[str, Any]) -> Advisory:
    identifier = document.get("id")
    identifier = identifier if isinstance(identifier, str) else "UNKNOWN"
    summary = document.get("summary")
    summary = summary if isinstance(summary, str) else ""
    severity, source = advisory_severity(document)
    aliases = tuple(
        item for item in (document.get("aliases") or []) if isinstance(item, str)
    )
    reference = f"https://osv.dev/vulnerability/{identifier}"
    return Advisory(
        identifier=identifier,
        summary=summary[:300],
        severity=severity,
        severity_source=source,
        aliases=aliases,
        reference=reference,
    )


def advisory_severity(document: dict[str, Any]) -> tuple[str, str]:
    """Pick a severity for an OSV record and say where it came from.

    Order of preference: the advisory database's own label (GitHub advisories
    publish LOW, MODERATE, HIGH or CRITICAL), then a CVSS v3 base score
    computed from the vector, then a CVSS v4 vector that ShipSafe does not
    score, and finally "unknown".
    """
    database_specific = document.get("database_specific")
    if isinstance(database_specific, dict):
        label = database_specific.get("severity")
        if isinstance(label, str) and label.strip().lower() in {
            "low",
            "moderate",
            "medium",
            "high",
            "critical",
        }:
            return _normalise_label(label), "advisory label"

    for affected in document.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        ecosystem_specific = affected.get("ecosystem_specific")
        if isinstance(ecosystem_specific, dict):
            label = ecosystem_specific.get("severity")
            if isinstance(label, str) and label.strip().lower() in {
                "low",
                "moderate",
                "medium",
                "high",
                "critical",
            }:
                return _normalise_label(label), "ecosystem label"

    for entry in document.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != "CVSS_V3":
            continue
        vector = entry.get("score")
        if not isinstance(vector, str):
            continue
        score = cvss3_base_score(vector)
        if score is not None:
            return _severity_from_score(score), "CVSS v3 base score"

    return "unknown", "not published"


def _normalise_label(label: str) -> str:
    lowered = label.strip().lower()
    return "medium" if lowered == "moderate" else lowered


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.5},
    },
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.0 or v3.1 base score from a vector string.

    Follows the specification's formula, including the round-up to one decimal
    place. Returns None when the vector is not a complete base metric vector.
    """
    if not vector.startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            return None
        name, _, value = part.partition(":")
        metrics[name] = value
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(name not in metrics for name in required):
        return None

    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return None
    try:
        availability = CVSS3_WEIGHTS["AV"][metrics["AV"]]
        attack_complexity = CVSS3_WEIGHTS["AC"][metrics["AC"]]
        privileges = CVSS3_WEIGHTS["PR"][scope][metrics["PR"]]
        user_interaction = CVSS3_WEIGHTS["UI"][metrics["UI"]]
        impact_weights = [CVSS3_WEIGHTS[name][metrics[name]] for name in ("C", "I", "A")]
    except KeyError:
        return None

    import math

    impact_sub = 1 - (
        (1 - impact_weights[0]) * (1 - impact_weights[1]) * (1 - impact_weights[2])
    )
    if scope == "U":
        impact = 6.42 * impact_sub
    else:
        impact = 7.52 * (impact_sub - 0.029) - 3.25 * (impact_sub - 0.02) ** 15
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * availability * attack_complexity * privileges * user_interaction
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    return _round_up(raw)


def _round_up(value: float) -> float:
    """CVSS round-up: round to one decimal, always upwards."""
    import math

    scaled = value * 10
    if scaled - int(scaled) < 1e-9:
        return round(value, 1)
    return math.floor(scaled + 1) / 10


# Lifecycle scripts that run code on the machine that installs the package.
_INSTALL_SCRIPTS = frozenset(
    {"preinstall", "install", "postinstall", "prepare"}
)


def _runs_an_install_script(version_document: dict[str, Any]) -> bool:
    """True when a single-version npm document declares an install script.

    The abbreviated document marks this with ``hasInstallScript``. A single
    version document has no such field, so the ``scripts`` map is read instead.
    Both are the registry's own data, never the scanned project's.
    """
    if version_document.get("hasInstallScript"):
        return True
    scripts = version_document.get("scripts")
    if not isinstance(scripts, dict):
        return False
    return any(
        isinstance(name, str) and name.lower() in _INSTALL_SCRIPTS and value
        for name, value in scripts.items()
    )
