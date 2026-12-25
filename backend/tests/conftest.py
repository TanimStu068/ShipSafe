import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

TEST_PASSWORD = "test-only-password"
TEST_APP_PASSWORD_ENV = "APP_PASSWORD"
TEST_DB_ENV = "SHIPSAFE_DB"


@pytest.fixture()
def client_factory(tmp_path):
    """Build a TestClient with a chosen APP_PASSWORD and a throwaway database."""
    created: list[TestClient] = []

    # A developer machine may have Gemini or an OpenAI-compatible model
    # exported. Tests must see the same empty environment on every machine, or
    # a real key would turn a built-in-text test into a network call.
    for name in (
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "AI_BASE_URL",
        "AI_API_KEY",
        "AI_MODEL",
    ):
        os.environ.pop(name, None)

    def build(password: str | None = TEST_PASSWORD) -> TestClient:
        if password is None:
            os.environ.pop(TEST_APP_PASSWORD_ENV, None)
        else:
            os.environ[TEST_APP_PASSWORD_ENV] = password
        os.environ[TEST_DB_ENV] = str(tmp_path / "test.db")
        client = TestClient(create_app())
        created.append(client)
        return client

    yield build

    for client in created:
        client.close()
    os.environ.pop(TEST_APP_PASSWORD_ENV, None)
    os.environ.pop(TEST_DB_ENV, None)


@pytest.fixture()
def client(client_factory) -> TestClient:
    return client_factory()


@pytest.fixture()
def logged_in(client: TestClient) -> TestClient:
    """A client that already holds a valid session cookie."""
    response = client.post("/api/login", json={"password": TEST_PASSWORD})
    assert response.status_code == 200
    return client
