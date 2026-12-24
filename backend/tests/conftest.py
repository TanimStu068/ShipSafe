import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture()
def client_factory():
    """Build a TestClient with a chosen APP_PASSWORD for one test."""
    created: list[TestClient] = []

    def build(password: str | None = "correct-horse") -> TestClient:
        if password is None:
            os.environ.pop("APP_PASSWORD", None)
        else:
            os.environ["APP_PASSWORD"] = password
        client = TestClient(create_app())
        created.append(client)
        return client

    yield build

    for client in created:
        client.close()
    os.environ.pop("APP_PASSWORD", None)


@pytest.fixture()
def client(client_factory) -> TestClient:
    return client_factory()
