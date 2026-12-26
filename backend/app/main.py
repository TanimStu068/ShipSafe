"""FastAPI application: health check, password login and the built React app.

Everything is served from one process on 0.0.0.0:8080 (blueprint sections 7 and
10). Scanner endpoints arrive in later tasks; this module only provides the
skeleton, authentication and static file serving.
"""

from __future__ import annotations

import logging
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .auth import (
    LoginRateLimiter,
    SessionStore,
    clear_session_cookie,
    client_address,
    password_matches,
    require_login,
    set_session_cookie,
)
from .agent import (
    AgentJobStore,
    AgentUnavailable,
    ScanFixStore,
    VerifiedFixStore,
    build_agent_model,
    run_agent,
)
from .artifacts import (
    ArtifactUnavailable,
    FixZipStore,
    TemporaryTreeStore,
    build_fixed_zip,
    build_project_zip,
    project_zip_filename,
    zip_filename,
)
from .ai import Explanation, builtin_explanation, explain_finding
from .consent import NOTICE as AI_NOTICE, NOTICE_TITLE as AI_NOTICE_TITLE, AiConsentStore
from .config import (
    EXPLAIN_MAX_REQUESTS,
    EXPLAIN_WINDOW_SECONDS,
    FRONTEND_DIST,
    MAX_CONCURRENT_FIXES,
    MAX_CONCURRENT_SCANS,
    MAX_UPLOAD_BYTES,
    SESSION_COOKIE_NAME,
    VERSION,
    database_path,
    load_ai_settings,
    load_gemini_settings,
    load_settings,
)
from .apply import ApplyError, apply_patches_to_text, apply_to_text, parse_patch
from .rescan import RescanUnavailable, plan_rescan
from .db import ScanStore
from .compare import compare_scans
from .demo import DemoUnavailable, generate_demo_tree, is_demo_source
from .explanations import LANGUAGES, normalise_language, rule_help
from .prompts import build_finding_prompt
from .fetch import (
    STAGE_CONNECT,
    STAGE_FETCH,
    STAGE_READ,
    IntakeError,
    SourceTree,
    load_from_github,
    load_from_zip,
    parse_github_url,
)
from .fixes import (
    DEPENDENCY_SCANNERS,
    FixStore,
    FixUnavailable,
    _file_text,
    generate_fix,
)
from .secret_fix import is_secret_finding, secret_fix_option, secret_word
from .models import Finding, ScannerName, Severity
from .progress import DONE, RUNNING, STAGE_REPORT, ScanJobStore
from .scan import run_scanners
from .verdict import compute_verdict

API_PREFIX = "/api"
logger = logging.getLogger("shipsafe.api")

# Why a rescan with fixes cannot be offered. The fixes were proven against the
# copy ShipSafe held, so without that copy there is nothing to apply them to.
RESCAN_COPY_GONE = (
    "ShipSafe no longer holds a copy of this code, so it cannot scan it again "
    "with your fixes applied. Upload the ZIP again to scan it afresh."
)


class LoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)


class ExplainRequest(BaseModel):
    """Only the language is accepted from the client.

    The finding itself is read from the database by id, so a client cannot send
    its own text to be explained or to be put into a model request.
    """

    language: str = Field(default="en", max_length=8)


def _registries(app: FastAPI) -> dict[str, object]:
    """The registry clients a fix may use, or an empty mapping for the real ones."""
    configured = getattr(app.state, "fix_registries", None)
    return configured if isinstance(configured, dict) else {}


def _ai_provider() -> tuple[str, str]:
    """Which model provider is configured, and the model name it will use.

    Gemini is checked first. Only names are returned here; no key and no base
    URL ever leaves the server.
    """
    gemini = load_gemini_settings()
    if gemini.configured:
        return "gemini", gemini.model
    openai = load_ai_settings()
    if openai.configured:
        return "openai", openai.model
    return "", ""


def _ai_notice_pending(app: FastAPI, session: str) -> bool:
    """True when Gemini is configured and this session has not read the notice."""
    provider, _ = _ai_provider()
    return provider == "gemini" and not app.state.ai_consent.has_acknowledged(session)


def _notice_only_explanation(record: dict[str, Any], language: str) -> Explanation:
    """ShipSafe's own text, with the notice, and no model request at all.

    This is what a reader sees before acknowledging the free-tier notice: the
    finding is still explained by ShipSafe, and nothing has been sent anywhere.
    """
    return replace(
        builtin_explanation(str(record["rule"]), language), notice=AI_NOTICE
    )


def create_app() -> FastAPI:
    app = FastAPI(
        title="ShipSafe",
        version=VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    sessions = SessionStore()
    limiter = LoginRateLimiter()
    store = ScanStore(database_path())
    jobs = ScanJobStore()
    # A background scan holds a thread and can call the network, so the number
    # running at once is capped. Without this a logged-in client could start
    # scans until the process runs out of threads or memory.
    scan_slots = threading.Semaphore(MAX_CONCURRENT_SCANS)
    # Generating a fix clones the repository and rescans it twice, so it holds
    # a slot of its own for the whole request.
    fix_slots = threading.Semaphore(MAX_CONCURRENT_FIXES)
    explain_limiter = LoginRateLimiter(
        max_failures=EXPLAIN_MAX_REQUESTS, window_seconds=EXPLAIN_WINDOW_SECONDS
    )
    fix_limiter = LoginRateLimiter(
        max_failures=EXPLAIN_MAX_REQUESTS, window_seconds=EXPLAIN_WINDOW_SECONDS
    )
    app.state.sessions = sessions
    app.state.limiter = limiter
    app.state.store = store
    app.state.jobs = jobs
    app.state.scan_slots = scan_slots
    app.state.fix_slots = fix_slots
    app.state.explain_limiter = explain_limiter
    app.state.fix_limiter = fix_limiter
    # Only a patch that passed its rescan is stored, and only long enough to be
    # downloaded.
    app.state.fix_store = FixStore()
    # Set by tests to answer registry lookups from recorded responses. None
    # means the real public registries are used.
    app.state.fix_registries = None
    # Set by tests to record what would be sent to a model. None means the real
    # HTTP transport is used, and only when AI_BASE_URL, AI_API_KEY and
    # AI_MODEL are all set.
    app.state.ai_transport = None
    # Set by tests to stand in for the official Gemini SDK client. None means
    # the real client is built from GEMINI_API_KEY and GEMINI_MODEL.
    app.state.gemini_model = None
    # Set by tests to stand in for the agent's model. None means the model
    # configured above is used.
    app.state.agent_model = None
    # The free-tier notice is shown before the first Gemini request, and
    # nothing is sent until the reader acknowledges it.
    app.state.ai_consent = AiConsentStore()
    # ``Fix with AI`` runs as a job so the screen can show each step as it
    # happens. A fix that already passed its rescan is kept here, so pressing
    # the button again reuses it instead of spending another model call.
    app.state.agent_jobs = AgentJobStore()
    app.state.verified_fixes = VerifiedFixStore()
    # Every patch that passed its rescan, kept per scan, so the whole project
    # can be downloaded with all of them applied at once.
    app.state.scan_fixes = ScanFixStore()
    # Uploaded code is kept in memory for a short expiry, so a patch and a fixed
    # ZIP can be offered for a ZIP scan, and is deleted as soon as it expires or
    # the cap pushes it out. Nothing is written to disk.
    app.state.temp_trees = TemporaryTreeStore()
    app.state.fix_zips = FixZipStore()

    @app.middleware("http")
    async def security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # The app loads only its own bundled script and stylesheet, so every
        # other source is refused. This is the defence in depth behind React's
        # own escaping: if a snippet ever reached the page as markup, the
        # browser would refuse to run it.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'",
        )
        if request.url.path.startswith(API_PREFIX):
            # An API answer can name scanned files and hold masked snippets, so
            # it must not be left in a shared cache or in the back-button
            # history after a logout.
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(IntakeError)
    async def intake_error_handler(request: Request, error: IntakeError) -> JSONResponse:
        """Turn a refused intake into a 400 with a safe message.

        The reason code is logged; the message is the only text sent back, so
        nothing from the scanned project or from git can leak to the client.
        """
        logger.warning("intake refused reason=%s", error.reason)
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": error.message, "reason": error.reason},
        )

    # Public so the Load Balancer can probe it without a session.
    @app.get(f"{API_PREFIX}/health")
    def health() -> dict[str, object]:
        settings = load_settings()
        return {
            "status": "ok",
            "service": "shipsafe",
            "version": app.version,
            "login_configured": settings.login_enabled,
            "frontend_built": (FRONTEND_DIST / "index.html").is_file(),
        }

    @app.post(f"{API_PREFIX}/login")
    def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, str]:
        settings = load_settings()
        if not settings.login_enabled:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Login is not configured. Set APP_PASSWORD.",
            )
        client = client_address(request)
        if limiter.is_blocked(client):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed attempts. Try again later.",
            )
        if not password_matches(payload.password, settings.app_password):
            limiter.record_failure(client)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Wrong password.",
            )
        limiter.clear(client)
        token = sessions.create()
        set_session_cookie(response, token)
        return {"status": "logged_in"}

    @app.post(f"{API_PREFIX}/logout")
    def logout(request: Request, response: Response) -> dict[str, str]:
        sessions.discard(request.cookies.get(SESSION_COOKIE_NAME))
        clear_session_cookie(response)
        return {"status": "logged_out"}

    @app.get(f"{API_PREFIX}/session")
    def session_state(request: Request) -> dict[str, bool]:
        settings = load_settings()
        if not settings.login_enabled:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Login is not configured. Set APP_PASSWORD.",
            )
        token = request.cookies.get(SESSION_COOKIE_NAME)
        return {"logged_in": sessions.is_valid(token)}

    @app.get(f"{API_PREFIX}/protected/ping")
    def protected_ping(request: Request) -> dict[str, str]:
        settings = load_settings()
        require_login(request, settings, sessions)
        return {"status": "ok"}

    @app.post(f"{API_PREFIX}/scans", status_code=status.HTTP_201_CREATED)
    def create_scan(
        request: Request,
        url: str | None = None,
        upload: UploadFile | None = File(default=None),
    ) -> dict[str, object]:
        require_login(request, load_settings(), sessions)
        if upload is None and url is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Send a GitHub URL or upload a ZIP file.",
            )
        if upload is not None:
            tree = load_from_zip(_read_upload(upload))
        else:
            tree = load_from_github(url or "")
        return _store_scan(store, tree, temp_trees=app.state.temp_trees)

    @app.post(f"{API_PREFIX}/scans/demo", status_code=status.HTTP_201_CREATED)
    def scan_demo(request: Request) -> dict[str, object]:
        """Generate ShipSafe's own demo app, scan it, and return the report.

        The app is written to a temporary folder by ``scripts/make_demo.py``,
        read as data exactly like an uploaded ZIP, and deleted before this
        function returns. Nothing in it is ever executed and none of its
        packages is ever installed. The stored source and a fixed note say the
        findings are planted flaws rather than problems in the reader's code.
        """
        require_login(request, load_settings(), sessions)
        _take_scan_slot(scan_slots)
        try:
            tree = generate_demo_tree()
            return _store_scan(store, tree, temp_trees=app.state.temp_trees)
        except DemoUnavailable as error:
            logger.error("the demo scan could not start")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(error)
            ) from error
        finally:
            scan_slots.release()

    @app.post(f"{API_PREFIX}/scans/progress", status_code=status.HTTP_202_ACCEPTED)
    def start_scan_with_progress(
        request: Request,
        url: str | None = None,
        upload: UploadFile | None = File(default=None),
    ) -> dict[str, object]:
        """Start a scan as a job so the Progress screen can follow it.

        The job is created before anything is fetched, so the screen has
        something to follow from the first moment. Everything - reaching the
        repository, cloning it, reading the files, the four scanners and the
        report - runs in one worker thread and reports each stage as it starts
        and as it ends.

        A refused URL or upload is still an immediate error: the URL is
        validated and the upload is read here, before the job starts.
        """
        require_login(request, load_settings(), sessions)
        if upload is None and url is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Send a GitHub URL or upload a ZIP file.",
            )
        if upload is not None:
            # Read and size-check the upload now, so a file that is too large
            # or not a ZIP is refused before a job exists.
            data = _read_upload(upload)
            try:
                load_from_zip(data)
            except IntakeError:
                raise
        else:
            # Validate the URL now, so a bad one is refused before a job exists.
            data = None
            parse_github_url(url or "")

        _take_scan_slot(scan_slots)
        job = jobs.create()

        def report(name: str, state: str) -> None:
            jobs.set_scanner(job.job_id, name, state)
            # The stage mirrors the scanner: "running" while it works, and
            # "done" once it has settled in any way. "done" means the step is
            # over, never that the scanner found nothing.
            stage_state = RUNNING if state == "running" else DONE
            jobs.set_stage(job.job_id, name, stage_state)

        def on_stage(key: str, state: str, detail: str) -> None:
            jobs.set_stage(job.job_id, key, state, detail)

        def work() -> None:
            try:
                try:
                    if data is not None:
                        # An upload is already in memory; there is nothing to
                        # connect to or download.
                        jobs.set_stage(job.job_id, STAGE_CONNECT, DONE)
                        jobs.set_stage(job.job_id, STAGE_FETCH, DONE, "upload")
                        tree = load_from_zip(data, on_stage=on_stage)
                    else:
                        tree = load_from_github(url or "", on_stage=on_stage)
                except IntakeError as error:
                    # The message is ShipSafe's own; the reason lets the screen
                    # offer the right way out. Nothing from git reaches here.
                    logger.warning("scan intake refused reason=%s", error.reason)
                    stage = STAGE_CONNECT if not error.reason.startswith("clone") else STAGE_FETCH
                    jobs.fail(job.job_id, error.message, reason=error.reason, stage=stage)
                    return
                except Exception:
                    logger.error("scan intake %s failed", job.job_id)
                    jobs.fail(
                        job.job_id,
                        "The scan could not be completed.",
                        reason="intake_failed",
                        stage=STAGE_FETCH,
                    )
                    return

                jobs.set_stage(job.job_id, STAGE_REPORT, RUNNING)
                try:
                    record = _store_scan(
                        store, tree, on_scanner=report, temp_trees=app.state.temp_trees
                    )
                except Exception:
                    # The exception text can quote scanned content, so the client
                    # only ever sees ShipSafe's own wording.
                    logger.error("background scan %s failed", job.job_id)
                    jobs.fail(
                        job.job_id,
                        "The scan could not be completed.",
                        reason="scan_failed",
                        stage=STAGE_REPORT,
                    )
                    return
                jobs.set_stage(job.job_id, STAGE_REPORT, DONE)
                jobs.finish(job.job_id, str(record["id"]))
            finally:
                scan_slots.release()

        threading.Thread(target=work, name=f"shipsafe-scan-{job.job_id[:8]}", daemon=True).start()
        return job.as_dict()

    @app.get(f"{API_PREFIX}/scans/progress/{{job_id}}")
    def scan_progress(job_id: str, request: Request) -> dict[str, object]:
        require_login(request, load_settings(), sessions)
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found."
            )
        return job.as_dict()

    @app.get(f"{API_PREFIX}/scans/{{scan_id}}")
    def get_scan(scan_id: str, request: Request) -> dict[str, object]:
        require_login(request, load_settings(), sessions)
        record = store.get_scan(scan_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        return record

    @app.post(f"{API_PREFIX}/scans/{{scan_id}}/rescan", status_code=status.HTTP_201_CREATED)
    def rescan(scan_id: str, request: Request) -> dict[str, object]:
        """Scan the same public repository again.

        Only a GitHub scan can be repeated: an uploaded ZIP cannot be fetched
        again, so it has to be uploaded again. The URL is rebuilt from the
        stored source, never from the request.
        """
        require_login(request, load_settings(), sessions)
        tree = _tree_for_rescan(store, scan_id)
        return _store_scan(store, tree, temp_trees=app.state.temp_trees)

    @app.post(
        f"{API_PREFIX}/scans/{{scan_id}}/rescan/progress",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def rescan_with_progress(scan_id: str, request: Request) -> dict[str, object]:
        """Repeat a GitHub scan as a job, so the Progress screen can follow it."""
        require_login(request, load_settings(), sessions)
        # The stored source is read and validated before a job exists, so a
        # scan that cannot be repeated is refused immediately.
        source = _rescan_source(store, scan_id)
        _take_scan_slot(scan_slots)
        job = jobs.create()

        def report(name: str, state: str) -> None:
            jobs.set_scanner(job.job_id, name, state)
            stage_state = RUNNING if state == "running" else DONE
            jobs.set_stage(job.job_id, name, stage_state)

        def on_stage(key: str, state: str, detail: str) -> None:
            jobs.set_stage(job.job_id, key, state, detail)

        def work() -> None:
            try:
                try:
                    tree = load_from_github(
                        f"https://github.com/{source[len('github:'):]}",
                        on_stage=on_stage,
                    )
                except IntakeError as error:
                    logger.warning("rescan intake refused reason=%s", error.reason)
                    jobs.fail(
                        job.job_id,
                        error.message,
                        reason=error.reason,
                        stage=STAGE_FETCH,
                    )
                    return
                except Exception:
                    logger.error("rescan intake %s failed", job.job_id)
                    jobs.fail(
                        job.job_id,
                        "The scan could not be completed.",
                        reason="intake_failed",
                        stage=STAGE_FETCH,
                    )
                    return

                jobs.set_stage(job.job_id, STAGE_REPORT, RUNNING)
                try:
                    record = _store_scan(
                        store, tree, on_scanner=report, temp_trees=app.state.temp_trees
                    )
                except Exception:
                    logger.error("background rescan %s failed", job.job_id)
                    jobs.fail(
                        job.job_id,
                        "The scan could not be completed.",
                        reason="scan_failed",
                        stage=STAGE_REPORT,
                    )
                    return
                jobs.set_stage(job.job_id, STAGE_REPORT, DONE)
                jobs.finish(job.job_id, str(record["id"]))
            finally:
                scan_slots.release()

        threading.Thread(target=work, name=f"shipsafe-rescan-{job.job_id[:8]}", daemon=True).start()
        return job.as_dict()

    @app.get(f"{API_PREFIX}/scans/{{scan_id}}/rescan-fixes")
    def rescan_with_fixes_state(scan_id: str, request: Request) -> dict[str, object]:
        """Whether this scan can be scanned again with its proven fixes applied.

        Only the copy ShipSafe still holds can be rescanned this way: the fixes
        were proven against it, so applying them to anything else would be a
        change nobody checked.
        """
        require_login(request, load_settings(), sessions)
        if store.get_scan(scan_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        tree = app.state.temp_trees.get(scan_id)
        fixed_files = app.state.scan_fixes.files(scan_id)
        if tree is None:
            return {
                "scan_id": scan_id,
                "available": False,
                "fixed_files": [],
                "reason": RESCAN_COPY_GONE,
            }
        return {
            "scan_id": scan_id,
            "available": True,
            "fixed_files": fixed_files,
            "reason": "",
        }

    @app.post(
        f"{API_PREFIX}/scans/{{scan_id}}/rescan-fixes/progress",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def rescan_with_fixes(scan_id: str, request: Request) -> dict[str, object]:
        """Scan the held copy again with every proven fix applied to it.

        This is how a reader sees what their fixes achieved. The original scan
        is never rewritten: the result is a new scan whose parent is this one,
        so the two can be compared.
        """
        require_login(request, load_settings(), sessions)
        if store.get_scan(scan_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        tree = app.state.temp_trees.get(scan_id)
        if tree is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=RESCAN_COPY_GONE
            )
        # Built before a job exists, so a project whose fixes cannot be put
        # together is refused immediately rather than after a long scan.
        try:
            plan = plan_rescan(tree, app.state.scan_fixes.diffs(scan_id))
        except RescanUnavailable as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(error)
            ) from error

        _take_scan_slot(scan_slots)
        job = jobs.create()

        def report(name: str, state: str) -> None:
            jobs.set_scanner(job.job_id, name, state)
            stage_state = RUNNING if state == "running" else DONE
            jobs.set_stage(job.job_id, name, stage_state)

        def work() -> None:
            try:
                for key in (STAGE_CONNECT, STAGE_FETCH, STAGE_READ):
                    jobs.set_stage(job.job_id, key, DONE)
                jobs.set_stage(job.job_id, STAGE_REPORT, RUNNING)
                try:
                    record = _store_scan(
                        store,
                        plan.tree,
                        on_scanner=report,
                        temp_trees=app.state.temp_trees,
                        parent_scan_id=scan_id,
                    )
                except Exception:
                    logger.error("rescan with fixes %s failed", job.job_id)
                    jobs.fail(
                        job.job_id,
                        "The scan could not be completed.",
                        reason="scan_failed",
                        stage=STAGE_REPORT,
                    )
                    return
                jobs.set_stage(job.job_id, STAGE_REPORT, DONE)
                jobs.finish(job.job_id, str(record["id"]))
            finally:
                scan_slots.release()

        threading.Thread(
            target=work, name=f"shipsafe-rescan-fixes-{job.job_id[:8]}", daemon=True
        ).start()
        return job.as_dict()

    @app.get(f"{API_PREFIX}/scans/{{scan_id}}/compare/{{old_id}}")
    def compare(scan_id: str, old_id: str, request: Request) -> dict[str, object]:
        """What was fixed, what remains and what is new between two scans.

        A finding that is gone only counts as fixed when the newer scan really
        looked where it was. Anything else that disappeared is reported as not
        confirmed fixed, with the reason.
        """
        require_login(request, load_settings(), sessions)
        if scan_id == old_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Choose two different scans to compare.",
            )
        new_scan = store.get_scan(scan_id)
        old_scan = store.get_scan(old_id)
        if new_scan is None or old_scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        return compare_scans(old_scan, new_scan).as_dict()

    @app.get(f"{API_PREFIX}/history")
    def history(request: Request) -> dict[str, object]:
        require_login(request, load_settings(), sessions)
        problems = store.most_common_problems()
        for problem in problems:
            # The plain-language title comes from ShipSafe's own table, so the
            # History screen never has to carry a second copy of it.
            problem["title"] = rule_help(str(problem["rule"]), "en").title
        return {
            "scans": store.list_history(),
            "most_common_problems": problems,
        }

    @app.post(f"{API_PREFIX}/findings/{{finding_id}}/explain")
    def explain(finding_id: str, payload: ExplainRequest, request: Request) -> dict[str, object]:
        """Explain one stored finding in English or Bangla.

        The explainer only writes words about a finding that already exists.
        It cannot change the verdict, the counts or the findings, so the answer
        is returned on its own and is never written back to the scan.

        The answer carries ShipSafe's own fixed ``story`` for the rule as well,
        so the plain-language story is present whether or not a model is set.
        """
        session = require_login(request, load_settings(), sessions)
        record = store.get_finding(finding_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
            )
        # Counted only once the finding is known to exist, so a wrong id
        # cannot be used to spend the operator's model budget.
        _take_explain_slot(explain_limiter, request)
        language = normalise_language(payload.language)
        # Before the notice has been read, nothing is sent: the reader gets
        # ShipSafe's own text and the notice itself.
        if _ai_notice_pending(app, session):
            return _notice_only_explanation(record, language).as_dict()
        gemini = load_gemini_settings()
        model = app.state.gemini_model
        if model is None and not gemini.configured:
            gemini = None
        # A transport set on the app is a test double for the OpenAI-compatible
        # provider, so Gemini is used only when there is none.
        transport = app.state.ai_transport
        if model is None and gemini is not None and transport is not None:
            gemini = None
        explanation = explain_finding(
            _finding_from_record(record),
            language,
            settings=load_ai_settings(),
            transport=transport,
            gemini=gemini,
            model=model,
        )
        return explanation.as_dict()

    @app.get(f"{API_PREFIX}/languages")
    def languages(request: Request) -> dict[str, object]:
        """The languages the explainer can write in, and which model is set.

        Only the provider name and the model name are returned. The key and the
        base URL never leave the server.
        """
        session = require_login(request, load_settings(), sessions)
        provider, model = _ai_provider()
        configured = bool(provider)
        return {
            "languages": list(LANGUAGES),
            "ai_configured": configured,
            "provider": provider,
            # The model name is safe to show; the key and base URL are not.
            "model": model if configured else "",
            # The notice is shown before the first Gemini request.
            "notice_required": provider == "gemini"
            and not app.state.ai_consent.has_acknowledged(session),
            "notice": AI_NOTICE if provider == "gemini" else "",
            "notice_title": AI_NOTICE_TITLE if provider == "gemini" else "",
        }

    @app.post(f"{API_PREFIX}/ai/notice/acknowledge")
    def acknowledge_ai_notice(request: Request) -> dict[str, str]:
        """Record that this session read the free-tier notice.

        The acknowledgement is held in memory for the session, so a restart
        asks again rather than assuming a notice nobody has seen.
        """
        session = require_login(request, load_settings(), sessions)
        app.state.ai_consent.acknowledge(session)
        return {"status": "acknowledged"}

    @app.get(f"{API_PREFIX}/findings/{{finding_id}}/prompt")
    def finding_prompt(finding_id: str, request: Request) -> dict[str, str]:
        """The one prompt ShipSafe writes for this finding.

        The Finding screen shows this text to copy, and ``Fix with AI`` gives
        the agent the very same text, so what the reader copies and what the
        agent is asked to do cannot drift apart.

        The finding is read from the database by id, so nothing a client sends
        is ever used to build it, and the snippet is masked again while the
        prompt is built. No model is involved, so this needs no notice, no
        model budget and no rate limit.
        """
        require_login(request, load_settings(), sessions)
        record = store.get_finding(finding_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
            )
        return {"prompt": build_finding_prompt(record)}

    @app.get(f"{API_PREFIX}/findings/{{finding_id}}/fix-option")
    def finding_fix_option(finding_id: str, request: Request) -> dict[str, object]:
        """Whether this finding can be fixed automatically, and what to do if not.

        The screen uses this to decide whether to offer "Fix with AI" at all.
        A finding ShipSafe cannot rewrite by rule shows short manual steps and
        the copy-prompt button instead of a button that would only fail.

        The file is read from ShipSafe's own copy when it still holds one, so
        the answer is about the code the scan actually read. Nothing is sent to
        a model, so this needs no notice and no model budget.
        """
        require_login(request, load_settings(), sessions)
        record = store.get_finding(finding_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
            )
        text: str | None = None
        if is_secret_finding(record):
            try:
                tree = _tree_for_fix(app, store, str(record["scan_id"]))
                text = _file_text(tree, str(record["file"]))
            except (HTTPException, FixUnavailable):
                # Without a copy of the file the answer is "we cannot tell", so
                # the button stays and the server decides when it is pressed.
                text = None
        option = secret_fix_option(record, text)
        return option.as_dict()

    @app.post(f"{API_PREFIX}/findings/{{finding_id}}/fix")
    def generate_finding_fix(finding_id: str, request: Request) -> dict[str, object]:
        """Offer a candidate patch for one stored finding, or say why not.

        The change is applied to a copy of the file inside ShipSafe, never to
        the scanned project, and the copy is thrown away afterwards. A patch is
        only offered when the finding is gone from the rescan of the copy, no
        new finding appeared, and both scans finished completely.
        """
        session = require_login(request, load_settings(), sessions)
        record = store.get_finding(finding_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
            )
        # Counted only once the finding is known to exist, so a wrong id cannot
        # be used to spend the operator's model budget.
        _take_explain_slot(fix_limiter, request)
        _take_fix_slot(fix_slots)
        try:
            # Nothing is sent to Gemini until the notice has been read. A
            # dependency upgrade is decided by a rule and sends nothing, so it
            # is never held back by the notice.
            needs_model = str(record.get("scanner", "")) not in DEPENDENCY_SCANNERS and not is_secret_finding(record)
            if needs_model and _ai_notice_pending(app, session):
                if not load_ai_settings().configured:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT, detail=AI_NOTICE
                    )
                gemini, model = None, None
            else:
                gemini = load_gemini_settings()
                model = app.state.gemini_model
                if model is None and not gemini.configured:
                    gemini = None
            tree = _tree_for_fix(app, store, str(record["scan_id"]))
            registries = _registries(app)
            # A transport set on the app is a test double for the
            # OpenAI-compatible provider, so Gemini is used only without one.
            transport = app.state.ai_transport
            if model is None and gemini is not None and transport is not None:
                gemini = None
            result = generate_fix(
                record,
                tree,
                settings=load_ai_settings(),
                store=app.state.fix_store,
                transport=transport,
                gemini=gemini,
                model=model,
                npm=registries.get("npm"),
                pypi=registries.get("pypi"),
                osv=registries.get("osv"),
            )
        finally:
            fix_slots.release()
        if result.passed:
            app.state.verified_fixes.add(finding_id, result)
            app.state.scan_fixes.add(str(record["scan_id"]), result)
            _offer_fixed_zip(app, tree, result)
        return result.as_dict()

    @app.post(f"{API_PREFIX}/findings/{{finding_id}}/agent", status_code=status.HTTP_202_ACCEPTED)
    def start_fix_agent(finding_id: str, request: Request) -> dict[str, object]:
        """Start ``Fix with AI`` for one finding and return a job to poll.

        The agent works on ShipSafe's own copy of the scanned tree with three
        tools only: read a file, propose an edit, and run the ShipSafe scan.
        A verified fix that already exists for this finding is reused, so no
        model request is made for it.
        """
        session = require_login(request, load_settings(), sessions)
        record = store.get_finding(finding_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
            )
        _take_explain_slot(fix_limiter, request)

        verified = app.state.verified_fixes.get(finding_id)
        if verified is not None:
            job = app.state.agent_jobs.create()
            app.state.agent_jobs.add_step(
                job.job_id,
                "verified_fix",
                "ok",
                "Reused the verified fix ShipSafe already proved for this finding.",
            )
            app.state.agent_jobs.finish(job.job_id, verified)
            return job.as_dict()

        # A secret finding is rewritten by ShipSafe's own rule, so no model is
        # asked for it and the free-tier notice does not hold it back.
        needs_model = str(record.get("scanner", "")) not in DEPENDENCY_SCANNERS and not is_secret_finding(record)
        if needs_model and _ai_notice_pending(app, session):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=AI_NOTICE,
            )

        # Refuse a source ShipSafe cannot re-read before any model is asked
        # for or any repository is fetched.
        _fix_source_ready(app, store, str(record["scan_id"]))

        gemini = load_gemini_settings()
        model = app.state.gemini_model
        if model is None and not gemini.configured:
            gemini = None
        transport = app.state.ai_transport
        if model is None and gemini is not None and transport is not None:
            gemini = None
        settings = load_ai_settings()
        agent_model = app.state.agent_model
        if needs_model and agent_model is None:
            try:
                agent_model = build_agent_model(settings, gemini, model, transport)
            except AgentUnavailable as error:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail=str(error)
                ) from error
        elif not needs_model:
            agent_model = None

        _take_fix_slot(fix_slots)
        try:
            tree = _tree_for_fix(app, store, str(record["scan_id"]))
        except BaseException:
            fix_slots.release()
            raise

        job = app.state.agent_jobs.create()
        registries = _registries(app)

        def work() -> None:
            try:
                if agent_model is None:
                    # A dependency finding and a secret finding are both decided
                    # by a rule, never a model. Nothing is sent anywhere.
                    wording = (
                        f"ShipSafe's own rule is rewriting the {secret_word(record)} line. "
                        "No model is asked, so nothing is sent anywhere."
                        if is_secret_finding(record)
                        else "ShipSafe's own rule is rewriting the manifest line."
                    )
                    app.state.agent_jobs.add_step(
                        job.job_id,
                        "run_scan",
                        "running",
                        wording,
                    )
                    result = generate_fix(
                        record,
                        tree,
                        settings=settings,
                        store=app.state.fix_store,
                        transport=transport,
                        npm=registries.get("npm"),
                        pypi=registries.get("pypi"),
                        osv=registries.get("osv"),
                    )
                else:
                    result = run_agent(
                        record,
                        tree,
                        agent_model,
                        app.state.fix_store,
                        on_step=lambda tool, state, detail: app.state.agent_jobs.add_step(
                            job.job_id, tool, state, detail
                        ),
                        npm=registries.get("npm"),
                        pypi=registries.get("pypi"),
                        osv=registries.get("osv"),
                    )
            except Exception:
                # The exception text can quote scanned content, so the client
                # only ever sees ShipSafe's own wording.
                logger.error("fix agent %s failed", job.job_id)
                app.state.agent_jobs.fail(
                    job.job_id, "The fix agent could not finish."
                )
                return
            finally:
                fix_slots.release()
            if result.passed:
                app.state.verified_fixes.add(finding_id, result)
                app.state.scan_fixes.add(str(record["scan_id"]), result)
                _offer_fixed_zip(app, tree, result)
            app.state.agent_jobs.finish(job.job_id, result)

        threading.Thread(
            target=work, name=f"shipsafe-agent-{job.job_id[:8]}", daemon=True
        ).start()
        return job.as_dict()

    @app.get(f"{API_PREFIX}/agent/{{job_id}}")
    def agent_progress(job_id: str, request: Request) -> dict[str, object]:
        """The steps ``Fix with AI`` has taken so far, and its result once done."""
        require_login(request, load_settings(), sessions)
        job = app.state.agent_jobs.get(job_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Agent job not found."
            )
        return job.as_dict()

    @app.get(f"{API_PREFIX}/fixes/{{fix_id}}/patch")
    def download_fix_patch(fix_id: str, request: Request) -> Response:
        """Download a patch that passed its rescan."""
        require_login(request, load_settings(), sessions)
        entry = app.state.fix_store.get(fix_id)
        if entry is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="That patch is no longer available. Generate the fix again.",
            )
        patch, filename = entry
        return Response(
            content=patch,
            media_type="text/x-diff",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_filename(filename)}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get(f"{API_PREFIX}/fixes/{{fix_id}}/zip")
    def download_fixed_zip(fix_id: str, request: Request) -> Response:
        """Download the fixed project as a ZIP.

        The ZIP is built from the temporary copy ShipSafe held while the fix was
        proven, and it expires with that copy. Nothing is ever pushed to the
        reader's repository: the download is theirs to apply.
        """
        require_login(request, load_settings(), sessions)
        entry = app.state.fix_zips.get(fix_id)
        if entry is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    "That fixed ZIP is no longer available, because the temporary "
                    "copy of the code has expired. Generate the fix again."
                ),
            )
        data, filename = entry
        return Response(
            content=data,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_filename(filename)}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get(f"{API_PREFIX}/scans/{{scan_id}}/project")
    def project_download_state(scan_id: str, request: Request) -> dict[str, object]:
        """Whether the whole project can be downloaded, and what it would hold.

        The answer never fetches anything: it says whether ShipSafe still holds
        the copy of the code, and which files a proven fix has changed in it.
        """
        require_login(request, load_settings(), sessions)
        record = store.get_scan(scan_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        files = app.state.scan_fixes.files(scan_id)
        held = app.state.temp_trees.get(scan_id) is not None
        repeatable = str(record.get("source", "")).startswith("github:")
        # A fix in a file the copy no longer holds cannot be applied, so the
        # answer says the project cannot be built rather than offering a link
        # that would fail.
        if held:
            tree = app.state.temp_trees.get(scan_id)
            held_paths = {item.path for item in tree.files} if tree is not None else set()
            if any(path not in held_paths for path in files):
                held = False
        return {
            "scan_id": scan_id,
            "available": held or repeatable,
            "fixed_files": files,
            "download_url": f"{API_PREFIX}/scans/{scan_id}/project.zip"
            if (held or repeatable)
            else "",
            "reason": ""
            if (held or repeatable)
            else (
                "ShipSafe no longer holds a copy of this code, so the project "
                "cannot be built. Scan it again to download it."
            ),
        }

    @app.get(f"{API_PREFIX}/scans/{{scan_id}}/project.zip")
    def download_project(scan_id: str, request: Request) -> Response:
        """Download the scanned project as a ZIP, with every proven fix applied.

        Only fixes that passed their own rescan are in it, so the ZIP never
        holds a change ShipSafe could not prove. It is built on request from
        the copy ShipSafe holds, nothing is written to disk, and nothing is
        pushed anywhere: the download is the reader's to apply.
        """
        require_login(request, load_settings(), sessions)
        record = store.get_scan(scan_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
            )
        tree = _tree_for_fix(app, store, scan_id)
        changes: dict[str, str] = {}
        try:
            for path, diffs in app.state.scan_fixes.diffs(scan_id).items():
                original = _file_text(tree, path)
                changes[path] = apply_patches_to_text(
                    original, [parse_patch(diff) for diff in diffs]
                )
            data = build_project_zip(tree, changes)
        except FixUnavailable:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "A file ShipSafe fixed is not in the copy of the code it "
                    "now holds, so the project cannot be built. Scan it again."
                ),
            ) from None
        except ApplyError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A proven fix no longer fits this copy of the code. Scan it again.",
            ) from None
        except ArtifactUnavailable as error:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(error)
            ) from error
        return Response(
            content=data,
            media_type="application/zip",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{safe_filename(project_zip_filename(str(record["source"])))}"'
                ),
                "X-Content-Type-Options": "nosniff",
            },
        )

    _mount_frontend(app)
    return app


def _read_upload(upload: UploadFile) -> bytes:
    """Read an upload, stopping as soon as it passes the size limit."""
    data = upload.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="That upload is larger than the limit.",
        )
    return data


def _take_scan_slot(slots: threading.Semaphore) -> None:
    """Take a scan slot, or refuse the request when the server is busy.

    A refused request is answered immediately rather than queued, so a burst
    of scans cannot build a backlog that keeps the server busy long after the
    client stopped asking.
    """
    if not slots.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="ShipSafe is already running as many scans as it allows. Try again shortly.",
        )


def _take_explain_slot(limiter: LoginRateLimiter, request: Request) -> None:
    """Limit explainer requests per client address.

    The explainer can call a paid model, so an authenticated client could
    otherwise spend the operator's budget by asking for the same explanation
    over and over.
    """
    client = client_address(request)
    if limiter.is_blocked(client):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many explanation requests. Try again shortly.",
        )
    limiter.record_failure(client)


_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._-]")

# A patch filename comes from a path in a scanned repository, so it is data.
# Anything outside a plain character set is replaced, so a quote or a control
# character can never reach a response header.
def safe_filename(name: str) -> str:
    """A download filename built only from characters that are safe in a header."""
    base = Path(name).name
    cleaned = _FILENAME_SAFE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "patch"
    return cleaned[:100]


def _take_fix_slot(slots: threading.Semaphore) -> None:
    """Refuse a fix request when ShipSafe is already generating as many as it allows.

    A fix re-reads the repository and rescans it twice, so an unbounded number
    of them would exhaust the server. It is refused rather than queued, so a
    burst fails fast instead of piling up.
    """
    if not slots.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="ShipSafe is already generating as many fixes as it allows. Try again shortly.",
        )


def _finding_from_record(record: dict[str, object]) -> Finding:
    """Rebuild a Finding from its stored row, so the explainer reads the same
    masked snippet the report shows."""
    return Finding(
        scanner=ScannerName(str(record["scanner"])),
        rule=str(record["rule"]),
        severity=Severity(str(record["severity"])),
        file=str(record["file"]),
        line=int(record["line"]),
        masked_snippet=str(record["masked_snippet"]),
        fingerprint=str(record["fingerprint"]),
        subject=str(record.get("subject", "")),
    )


def _rescan_source(store: ScanStore, scan_id: str) -> str:
    """The stored source a rescan may use, or a refusal.

    The source comes from the stored scan, never from the request, so a rescan
    cannot be pointed at a different repository. An uploaded ZIP cannot be
    rescanned: there is nothing to fetch again, and the temporary copy ShipSafe
    kept is only there long enough to offer a fix.
    """
    record = store.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
        )
    source = str(record.get("source", ""))
    if is_demo_source(source):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This scan was of ShipSafe's own demo app, whose temporary copy "
                "has expired. Press “Try a vulnerable app” to generate a new one."
            ),
        )
    if not source.startswith("github:"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This scan was of an uploaded ZIP, which cannot be fetched again. "
                "Upload the ZIP again to compare."
            ),
        )
    return source


def _tree_for_rescan(store: ScanStore, scan_id: str) -> SourceTree:
    """Fetch the same public repository a stored scan came from."""
    source = _rescan_source(store, scan_id)
    try:
        return load_from_github(f"https://github.com/{source[len('github:'):]}")
    except IntakeError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=error.message
        ) from error


def _fix_source_ready(app: FastAPI, store: ScanStore, scan_id: str) -> None:
    """Refuse a fix whose source cannot be read, before any model is asked.

    An uploaded ZIP or the demo app is only fixable while the temporary copy
    ShipSafe kept is still there. Once it has expired the answer is a refusal,
    and nothing has been fetched or sent anywhere.
    """
    if app.state.temp_trees.get(scan_id) is not None:
        return
    _rescan_source(store, scan_id)


def _tree_for_fix(app: FastAPI, store: ScanStore, scan_id: str) -> SourceTree:
    """The tree a fix works on: the temporary copy if it is still held, else a fetch."""
    cached = app.state.temp_trees.get(scan_id)
    if cached is not None:
        return cached
    return _tree_for_rescan(store, scan_id)


def _offer_fixed_zip(app: FastAPI, tree: SourceTree, result) -> None:
    """Build the fixed ZIP for a patch that passed its rescan.

    Nothing is pushed anywhere: the ZIP is a download the reader applies
    themselves. It is held only as long as the temporary copy of the code.
    """
    if not result.passed or not result.diff:
        return
    try:
        parsed = parse_patch(result.applied_diff or result.diff)
        original = _file_text(tree, parsed.path)
        new_text = apply_to_text(original, parsed)
        data = build_fixed_zip(tree, parsed.path, new_text)
    except (ApplyError, ArtifactUnavailable, FixUnavailable):
        # The patch download is still offered; only the ZIP is missing.
        return
    # A secret fix has no patch id, because its patch is never downloadable, so
    # the ZIP gets an id of its own.
    zip_id = result.fix_id or uuid.uuid4().hex
    app.state.fix_zips.add(zip_id, data, zip_filename(parsed.path))
    result.zip_url = f"/api/fixes/{zip_id}/zip"


def _store_scan(
    store: ScanStore,
    tree: SourceTree,
    on_scanner: Callable[[str, str], None] | None = None,
    temp_trees: TemporaryTreeStore | None = None,
    parent_scan_id: str = "",
) -> dict[str, object]:
    result = run_scanners(tree, on_scanner=on_scanner)
    verdict = compute_verdict(
        result.findings, result.scanner_states, result.skipped_files
    )
    scan_id = store.create_scan(
        source=result.source,
        status="complete",
        verdict=verdict,
        findings=result.findings,
        scanner_states=result.scanner_states,
        skipped_files=result.skipped_files,
        notes=result.notes,
        coverage=result.coverage,
        scanner_failures=result.scanner_failures,
        parent_scan_id=parent_scan_id,
    )
    record = store.get_scan(scan_id)
    if record is None:  # pragma: no cover - the row was just written
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The scan could not be stored.",
        )
    if temp_trees is not None:
        # Held only for the short expiry of the store, and never written to
        # disk, so a patch and a fixed ZIP can be offered for this scan.
        temp_trees.put(scan_id, tree)
    return record


def _mount_frontend(app: FastAPI) -> None:
    """Serve the built React app and fall back to index.html for its routes."""
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not found."})
        index_file = FRONTEND_DIST / "index.html"
        if not index_file.is_file():
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Frontend is not built. Run the frontend build first."
                },
            )
        candidate = _safe_dist_path(full_path)
        if candidate is not None:
            return FileResponse(candidate)
        return FileResponse(index_file)


def _safe_dist_path(relative_path: str) -> Path | None:
    """Resolve a request path inside the built frontend, or return None.

    Anything that resolves outside the build folder is rejected, so encoded
    traversal sequences cannot read files from the rest of the machine.
    """
    if not relative_path or relative_path.endswith("/"):
        return None
    dist_root = FRONTEND_DIST.resolve()
    candidate = (dist_root / relative_path).resolve()
    if not candidate.is_relative_to(dist_root) or not candidate.is_file():
        return None
    return candidate


app = create_app()


def main() -> None:
    import uvicorn

    settings = load_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
