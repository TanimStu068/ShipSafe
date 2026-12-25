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

VERSION = "0.1.0"

SESSION_COOKIE_NAME = "shipsafe_session"
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60
LOGIN_WINDOW_SECONDS = 5 * 60
LOGIN_MAX_FAILURES = 5
MAX_ACTIVE_SESSIONS = 200
# How many client addresses the login limiter remembers. An attacker who
# rotates source addresses would otherwise grow that table without limit.
MAX_TRACKED_CLIENTS = 10_000
TEST_DB_ENV_NAME = "SHIPSAFE_DB"

# Optional AI explainer (blueprint section 5). All three must be set for the
# explainer to be used; without them ShipSafe shows its own built-in text.
AI_BASE_URL_ENV = "AI_BASE_URL"
AI_API_KEY_ENV = "AI_API_KEY"
AI_MODEL_ENV = "AI_MODEL"

# Optional Gemini provider (blueprint section 5). Both must be set for Gemini
# to be used. The key is read from the server environment only, so it is never
# in the browser bundle, a log line, or git.
GEMINI_API_KEY_ENV = "GEMINI_API_KEY"
GEMINI_MODEL_ENV = "GEMINI_MODEL"

# Intake limits (blueprint section 8: "Limit size, file count and time").
# The blueprint gives no numbers, so these are ShipSafe's own defaults and are
# reported in docs/PUKU_FIELD_REPORT.md as a blueprint gap.
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_FILES = 5000
SCAN_TIMEOUT_SECONDS = 60

# How long a clone may take, and how long the GitHub ZIP fallback may take.
# Both are read from the environment so an operator on a slow link can raise
# them without editing code. The value is clamped, so a typo cannot turn the
# limit off or make it absurdly small.
CLONE_TIMEOUT_ENV = "SHIPSAFE_CLONE_TIMEOUT_SECONDS"
CLONE_TIMEOUT_SECONDS = 120
MIN_CLONE_TIMEOUT_SECONDS = 10
MAX_CLONE_TIMEOUT_SECONDS = 900

# How long the reachability probe may take before ShipSafe calls the network
# unreachable. Kept short: it only answers "does this repository exist".
PROBE_TIMEOUT_SECONDS = 15

# The hosts the ZIP fallback may download from. The URL is rebuilt from the
# validated owner/repo pair, and a redirect anywhere else is refused.
ZIP_DOWNLOAD_HOSTS = frozenset({"codeload.github.com"})
ZIP_DOWNLOAD_MAX_BYTES = MAX_UPLOAD_BYTES

# A scan runs in a worker thread, so an unauthenticated-but-logged-in client
# could otherwise start an unbounded number of them at once. Two scans at a
# time is enough for a lab deployment; a third request is refused rather than
# queued, so a burst cannot pile up work.
MAX_CONCURRENT_SCANS = 2

# Generating a fix re-reads the repository and runs two full rescans, so it is
# far heavier than an explanation. It is capped separately from scans: two at a
# time, and a request beyond that is refused rather than queued, so a burst
# cannot pile up clones, rescans and model calls.
MAX_CONCURRENT_FIXES = 2

# The explainer can call a paid model, so it is limited per client address.
# Opening a finding asks for an explanation, so the limit has to allow a
# reader to work through a report: 60 a minute still stops a client from
# draining an operator's model budget.
EXPLAIN_MAX_REQUESTS = 60
EXPLAIN_WINDOW_SECONDS = 60

# Directories that are never read from a scanned project.
# ``.shipsafe`` holds ShipSafe's own scan snapshot and the backups made before
# a local patch is applied. It is never scanned: a backup is a copy of code
# ShipSafe already read, and counting it again would double every finding.
IGNORED_DIR_NAMES = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".shipsafe"}
)


@dataclass(frozen=True)
class Settings:
    app_password: str
    host: str
    port: int

    @property
    def login_enabled(self) -> bool:
        return bool(self.app_password)


@dataclass(frozen=True)
class AiSettings:
    """Where the optional explainer model lives. Read from the environment only.

    No value here is ever read from a scanned project, and the key is never
    logged or returned to a client.
    """

    base_url: str
    api_key: str
    model: str

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    @property
    def chat_url(self) -> str:
        """The OpenAI-compatible chat completions endpoint for ``base_url``."""
        return f"{self.base_url.rstrip('/')}/chat/completions"


@dataclass(frozen=True)
class GeminiSettings:
    """Where Gemini lives. Read from the environment only."""

    api_key: str
    model: str

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.model)


def clone_timeout_seconds() -> int:
    """The clone timeout, from the environment, clamped to a sane range.

    A value that is not a number falls back to the default rather than
    disabling the limit.
    """
    raw = os.environ.get(CLONE_TIMEOUT_ENV, "").strip()
    if not raw:
        return CLONE_TIMEOUT_SECONDS
    try:
        value = int(raw)
    except ValueError:
        return CLONE_TIMEOUT_SECONDS
    return max(MIN_CLONE_TIMEOUT_SECONDS, min(MAX_CLONE_TIMEOUT_SECONDS, value))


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


def load_ai_settings() -> AiSettings:
    """Read the explainer settings from the environment on every call."""
    return AiSettings(
        base_url=os.environ.get(AI_BASE_URL_ENV, "").strip(),
        api_key=os.environ.get(AI_API_KEY_ENV, "").strip(),
        model=os.environ.get(AI_MODEL_ENV, "").strip(),
    )


def load_gemini_settings() -> GeminiSettings:
    """Read the Gemini settings from the environment on every call.

    ``GEMINI_MODEL`` is optional: with only ``GEMINI_API_KEY`` set, the model
    named in Google's documentation for the free tier is used.
    """
    from .gemini import DEFAULT_GEMINI_MODEL

    return GeminiSettings(
        api_key=os.environ.get(GEMINI_API_KEY_ENV, "").strip(),
        model=os.environ.get(GEMINI_MODEL_ENV, "").strip() or DEFAULT_GEMINI_MODEL,
    )
