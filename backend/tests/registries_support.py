"""Shared helpers for the package and vulnerability tests.

Every test in this package runs against recorded responses only. No test
touches the network, so the suite is deterministic and works offline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.registries import RegistryUnavailable

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


class RecordingTransport:
    """Answers from a routing table and records every call.

    A route maps a substring of the URL to either a ``(status, document)``
    pair, a callable that receives the URL and returns that pair, or an
    exception instance to raise.
    """

    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes
        self.calls: list[dict[str, Any]] = []

    def _answer(self, url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
        for prefix, answer in self.routes.items():
            if prefix in url:
                if isinstance(answer, Exception):
                    raise answer
                if callable(answer):
                    return answer(url, headers)
                return answer
        raise AssertionError(f"unexpected request to {url}")

    def get_json(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 8.0
    ) -> tuple[int, Any]:
        self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "timeout": timeout})
        return self._answer(url, headers)

    def post_json(
        self, url: str, payload: dict[str, Any], timeout: float = 8.0
    ) -> tuple[int, Any]:
        self.calls.append({"method": "POST", "url": url, "payload": payload, "timeout": timeout})
        return self._answer(url, None)

    def urls(self) -> list[str]:
        return [call["url"] for call in self.calls]

    def count(self, fragment: str) -> int:
        return sum(1 for url in self.urls() if fragment in url)


def npm_routes(abbreviated: Any, time_document: Any | None = None) -> dict[str, Any]:
    """Routes for one npm package: abbreviated document, then the time map."""

    def answer(url: str, headers: dict[str, str] | None) -> tuple[int, Any]:
        accept = (headers or {}).get("Accept", "")
        if accept.startswith("application/vnd.npm"):
            return 200, abbreviated
        if time_document is None:
            raise RegistryUnavailable("the full document was not recorded")
        return 200, time_document

    return {"registry.npmjs.org": answer}


def pypi_routes(document: Any) -> dict[str, Any]:
    return {"pypi.org": (200, document)}


def not_found_route() -> dict[str, Any]:
    return {"registry.npmjs.org": (404, None), "pypi.org": (404, None)}


def unavailable_route() -> dict[str, Any]:
    return {
        "registry.npmjs.org": RegistryUnavailable("the request failed"),
        "pypi.org": RegistryUnavailable("the request failed"),
        "api.osv.dev": RegistryUnavailable("the request failed"),
    }
