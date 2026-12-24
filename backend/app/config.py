"""Runtime configuration, read from environment variables.

The password and any future secrets come from the environment only. Nothing
here reads a configuration file from a scanned project (blueprint section 8).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = BACKEND_DIR.parent
FRONTEND_DIST = REPO_DIR / "frontend" / "dist"

SESSION_COOKIE_NAME = "shipsafe_session"
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60
LOGIN_WINDOW_SECONDS = 5 * 60
LOGIN_MAX_FAILURES = 5
MAX_ACTIVE_SESSIONS = 200


@dataclass(frozen=True)
class Settings:
    app_password: str
    host: str
    port: int

    @property
    def login_enabled(self) -> bool:
        return bool(self.app_password)


def load_settings() -> Settings:
    """Read settings from the environment on every call.

    Reading lazily keeps tests able to change the environment between cases
    without reimporting the application module.
    """
    return Settings(
        app_password=os.environ.get("APP_PASSWORD", ""),
        host=os.environ.get("APP_HOST", "0.0.0.0"),
        port=int(os.environ.get("APP_PORT", "8080")),
    )
