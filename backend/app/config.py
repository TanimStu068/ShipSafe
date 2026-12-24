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
TEST_DB_ENV_NAME = "SHIPSAFE_DB"

# Intake limits (blueprint section 8: "Limit size, file count and time").
# The blueprint gives no numbers, so these are ShipSafe's own defaults and are
# reported in docs/PUKU_FIELD_REPORT.md as a blueprint gap.
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_FILES = 5000
CLONE_TIMEOUT_SECONDS = 60
SCAN_TIMEOUT_SECONDS = 60

# Directories that are never read from a scanned project.
IGNORED_DIR_NAMES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__"})


@dataclass(frozen=True)
class Settings:
    app_password: str
    host: str
    port: int

    @property
    def login_enabled(self) -> bool:
        return bool(self.app_password)


def database_path() -> Path:
    """SQLite file location. ``*.db`` is ignored by git."""
    configured = os.environ.get("SHIPSAFE_DB")
    if configured:
        return Path(configured)
    return BACKEND_DIR / "shipsafe.db"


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
