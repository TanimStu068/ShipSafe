"""FastAPI application: health check, password login and the built React app.

Everything is served from one process on 0.0.0.0:8080 (blueprint sections 7 and
10). Scanner endpoints arrive in later tasks; this module only provides the
skeleton, authentication and static file serving.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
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
from .config import FRONTEND_DIST, SESSION_COOKIE_NAME, load_settings

API_PREFIX = "/api"


class LoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)


def create_app() -> FastAPI:
    app = FastAPI(
        title="ShipSafe",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    sessions = SessionStore()
    limiter = LoginRateLimiter()
    app.state.sessions = sessions
    app.state.limiter = limiter

    @app.middleware("http")
    async def security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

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

    _mount_frontend(app)
    return app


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
