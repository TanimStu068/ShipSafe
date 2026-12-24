"""Tests for serving the built React app from the same process.

These tests need `frontend/dist` to exist (run the frontend build first).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import FRONTEND_DIST

pytestmark = pytest.mark.skipif(
    not (FRONTEND_DIST / "index.html").is_file(),
    reason="frontend/dist is missing; run `npm run build` in frontend/",
)


def test_root_serves_the_built_app(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert '<div id="root"></div>' in response.text


def test_client_route_falls_back_to_index(client: TestClient) -> None:
    response = client.get("/report")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")


def test_hashed_asset_is_served(client: TestClient) -> None:
    assets = sorted((FRONTEND_DIST / "assets").glob("*.js"))
    assert assets, "no JavaScript bundle was built"
    response = client.get(f"/assets/{assets[0].name}")
    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]


def test_unknown_asset_is_404(client: TestClient) -> None:
    assert client.get("/assets/does-not-exist.js").status_code == 404


def test_health_reports_the_build_is_served(client: TestClient) -> None:
    assert client.get("/api/health").json()["frontend_built"] is True


@pytest.mark.parametrize(
    "path",
    [
        "/../../etc/passwd",
        "/..%2f..%2fetc%2fpasswd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/assets/../../backend/app/main.py",
        "/assets/..%2f..%2fbackend%2fapp%2fmain.py",
    ],
)
def test_path_traversal_cannot_read_files_outside_dist(
    client: TestClient, path: str
) -> None:
    response = client.get(path)
    body = response.text
    assert "root:x:" not in body
    assert "create_app" not in body
    if response.status_code == 200:
        # A 200 must be the single-page fallback, never a real file.
        assert '<div id="root"></div>' in body


def test_unknown_api_path_does_not_fall_back_to_the_app(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize(
    "path",
    [
        "/api/%2e%2e/backend/app/main.py",
        "/api/..%2fbackend/app/main.py",
        "/api/./nope",
    ],
)
def test_encoded_api_traversal_stays_json_404(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert "create_app" not in response.text


def test_client_normalised_api_traversal_never_reads_source(
    client: TestClient,
) -> None:
    # The HTTP client collapses "/api/../" before sending, so the server sees
    # "/backend/app/main.py" and answers with the single-page fallback.
    response = client.get("/api/../backend/app/main.py")
    assert "create_app" not in response.text
    if response.status_code == 200:
        assert '<div id="root"></div>' in response.text
