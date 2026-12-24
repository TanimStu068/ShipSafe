"""Tests for the health endpoint and password login."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.auth import LoginRateLimiter, SessionStore, password_matches
from app.config import LOGIN_MAX_FAILURES, SESSION_COOKIE_NAME
from conftest import TEST_PASSWORD


def test_health_is_public_and_reports_login_state(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "shipsafe"
    assert body["login_configured"] is True


def test_health_needs_no_session(client: TestClient) -> None:
    assert "set-cookie" not in client.get("/api/health").headers


def test_wrong_password_is_rejected(client: TestClient) -> None:
    response = client.post("/api/login", json={"password": "wrong"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Wrong password."
    assert SESSION_COOKIE_NAME not in response.cookies


def test_correct_password_sets_httponly_cookie(client: TestClient) -> None:
    response = client.post("/api/login", json={"password": TEST_PASSWORD})
    assert response.status_code == 200
    assert response.json() == {"status": "logged_in"}
    cookie_header = response.headers["set-cookie"]
    assert SESSION_COOKIE_NAME in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=lax" in cookie_header.replace("samesite", "SameSite")


def test_protected_route_requires_login(client: TestClient) -> None:
    assert client.get("/api/protected/ping").status_code == 401


def test_protected_route_works_after_login(client: TestClient) -> None:
    client.post("/api/login", json={"password": TEST_PASSWORD})
    response = client.get("/api/protected/ping")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_session_state_tracks_login_and_logout(client: TestClient) -> None:
    assert client.get("/api/session").json() == {"logged_in": False}
    client.post("/api/login", json={"password": TEST_PASSWORD})
    assert client.get("/api/session").json() == {"logged_in": True}
    assert client.post("/api/logout").status_code == 200
    assert client.get("/api/session").json() == {"logged_in": False}
    assert client.get("/api/protected/ping").status_code == 401


def test_logout_without_session_is_harmless(client: TestClient) -> None:
    assert client.post("/api/logout").status_code == 200


def test_forged_cookie_is_rejected(client: TestClient) -> None:
    client.cookies.set(SESSION_COOKIE_NAME, "not-a-real-token")
    assert client.get("/api/protected/ping").status_code == 401


def test_login_is_unavailable_without_app_password(client_factory) -> None:
    client = client_factory(password=None)
    assert client.get("/api/health").json()["login_configured"] is False
    assert client.post("/api/login", json={"password": "anything"}).status_code == 503
    assert client.get("/api/protected/ping").status_code == 503


def test_empty_password_in_environment_never_matches(client_factory) -> None:
    client = client_factory(password="")
    assert client.post("/api/login", json={"password": ""}).status_code == 422
    assert client.post("/api/login", json={"password": "x"}).status_code == 503


def test_missing_password_field_is_rejected(client: TestClient) -> None:
    assert client.post("/api/login", json={}).status_code == 422


def test_repeated_failures_are_rate_limited(client: TestClient) -> None:
    for _ in range(LOGIN_MAX_FAILURES):
        assert client.post("/api/login", json={"password": "wrong"}).status_code == 401
    blocked = client.post("/api/login", json={"password": "wrong"})
    assert blocked.status_code == 429
    # The correct password is refused too while the window is open.
    assert client.post("/api/login", json={"password": TEST_PASSWORD}).status_code == 429


def test_password_is_never_echoed_back(client: TestClient) -> None:
    response = client.post("/api/login", json={"password": TEST_PASSWORD})
    assert TEST_PASSWORD not in response.text
    failure = client.post("/api/login", json={"password": "leaked-attempt"})
    assert "leaked-attempt" not in failure.text


def test_security_headers_are_present(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_unknown_api_path_returns_json_404(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json()["detail"] == "Not found."


def test_password_comparison_helper() -> None:
    assert password_matches("abc", "abc") is True
    assert password_matches("abc", "abd") is False
    assert password_matches("", "") is False
    assert password_matches("abc", "") is False


def test_session_store_expiry_and_capacity() -> None:
    store = SessionStore(max_sessions=2)
    first = store.create(now=0.0)
    second = store.create(now=0.0)
    assert store.is_valid(first, now=1.0) is True
    third = store.create(now=0.0)
    assert store.is_valid(first, now=1.0) is False  # oldest dropped
    assert store.is_valid(second, now=1.0) is True
    assert store.is_valid(third, now=1.0) is True
    store.discard(second)
    assert store.is_valid(second, now=1.0) is False


def test_session_store_expires_old_tokens() -> None:
    store = SessionStore()
    token = store.create(now=0.0)
    far_future = 10 * 24 * 60 * 60
    assert store.is_valid(token, now=far_future) is False
    assert store.is_valid(token, now=far_future) is False


def test_rate_limiter_window_slides() -> None:
    limiter = LoginRateLimiter(max_failures=2, window_seconds=60)
    limiter.record_failure("1.2.3.4", now=0.0)
    limiter.record_failure("1.2.3.4", now=1.0)
    assert limiter.is_blocked("1.2.3.4", now=2.0) is True
    assert limiter.is_blocked("1.2.3.4", now=62.0) is False
    assert limiter.is_blocked("5.6.7.8", now=2.0) is False


def test_rate_limiter_clear_and_reset() -> None:
    limiter = LoginRateLimiter(max_failures=1, window_seconds=60)
    limiter.record_failure("1.2.3.4", now=0.0)
    assert limiter.is_blocked("1.2.3.4", now=1.0) is True
    limiter.clear("1.2.3.4")
    assert limiter.is_blocked("1.2.3.4", now=1.0) is False
    limiter.record_failure("1.2.3.4", now=0.0)
    limiter.reset()
    assert limiter.is_blocked("1.2.3.4", now=1.0) is False


def test_the_login_limiter_table_is_bounded() -> None:
    """An attacker rotating source addresses must not grow the table forever."""
    limiter = LoginRateLimiter(max_failures=5, window_seconds=60, max_clients=50)
    for index in range(5000):
        limiter.record_failure(f"10.0.{index // 256}.{index % 256}", now=0.0)
    assert len(limiter._failures) <= 50


def test_idle_clients_are_forgotten() -> None:
    limiter = LoginRateLimiter(max_failures=5, window_seconds=60, max_clients=50)
    for index in range(20):
        limiter.record_failure(f"c{index}", now=0.0)
    assert len(limiter._failures) == 20
    # A new failure after the window has passed forgets the idle entries.
    limiter.record_failure("fresh", now=1000.0)
    assert len(limiter._failures) == 1


def test_the_security_headers_include_a_content_policy(client: TestClient) -> None:
    response = client.get("/api/health")
    policy = response.headers["content-security-policy"]
    assert "default-src 'self'" in policy
    assert "object-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy


def test_api_answers_are_not_stored_in_a_cache(client: TestClient) -> None:
    """An API answer can hold a masked snippet and a file name."""
    response = client.get("/api/health")
    assert response.headers["cache-control"] == "no-store"
