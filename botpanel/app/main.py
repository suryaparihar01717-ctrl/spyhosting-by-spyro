"""FastAPI entrypoint with instant /healthz, security headers, strict CORS/CSRF Origin checks, ordered boot sequence, and SIGTERM shutdown."""

import asyncio
import logging
import signal
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app.auth import router as auth_router
from app.config import get_settings
from app.db import db
from app.manager import manager
from app.routes.api import router as api_router
from app.routes.views import router as views_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
log = logging.getLogger("botpanel.main")
settings = get_settings()

_boot_task: asyncio.Task | None = None
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://unpkg.com https://cdnjs.cloudflare.com https://challenges.cloudflare.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    "media-src 'self'; "
    "frame-src https://challenges.cloudflare.com; "
    "connect-src 'self' ws: wss: https://challenges.cloudflare.com; "
    "frame-ancestors 'none'; "
    "base-uri 'self';"
)


def _extract_origin(header_val: str) -> str:
    if not header_val:
        return ""
    parsed = urlparse(header_val.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _is_origin_allowed(origin: str, request: Request) -> bool:
    cleaned = origin.rstrip("/").lower()
    if settings.allowed_origins_list:
        return cleaned in [o.lower() for o in settings.allowed_origins_list]

    host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().lower()
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip().lower()
    if not host:
        return False
    return cleaned == f"{proto}://{host}" or cleaned == f"https://{host}" or cleaned == f"http://{host}"


async def _boot_sequence() -> None:
    """
    Boot order:
    a. /healthz already serving from memory before this runs
    b. Connect DB (5x 2s backoff), create tables if missing, else mark read-only
    c. Seed admin user from ADMIN_EMAIL / ADMIN_PASSWORD if users table is empty
    d. Restore bot files from FILES_REPO + Postgres bot_files + offline /app/wheels
    e. Relaunch bots previously marked 'running' via 'restarting' state (once)
    f. Start psutil watchdog loop
    """
    try:
        connected = await db.connect_with_retries(attempts=5, backoff_seconds=2.0)
        if connected:
            await db.seed_admin_if_empty(settings.admin_email, settings.admin_password)
            await manager.restore_all_bot_files()
            await manager.relaunch_running_bots()
        else:
            log.warning("Booting in DB read-only mode; /healthz remains healthy.")
    except Exception as exc:
        log.exception("Boot sequence encountered an error: %s", exc)
    finally:
        manager.start_watchdog()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _boot_task
    settings.ensure_dirs()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, lambda s=sig: log.info("Received signal %s; initiating graceful shutdown.", s.name))
        except (NotImplementedError, RuntimeError):
            pass

    _boot_task = asyncio.create_task(_boot_sequence())
    try:
        yield
    finally:
        if _boot_task and not _boot_task.done():
            _boot_task.cancel()
            try:
                await _boot_task
            except asyncio.CancelledError:
                pass
        await manager.shutdown()


_is_prod = settings.env.lower() == "production"
app = FastAPI(
    title=settings.app_name,
    lifespan=lifespan,
    docs_url=None if _is_prod else "/api/docs",
    openapi_url=None if _is_prod else "/openapi.json",
    redoc_url=None,
)


@app.middleware("http")
async def security_and_origin_middleware(request: Request, call_next):
    origin = request.headers.get("origin", "").strip()
    referer_origin = _extract_origin(request.headers.get("referer", ""))
    fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()

    # Reject cross-origin mutating requests (CSRF & unauthorized origin protection)
    if request.method in _MUTATING_METHODS:
        if fetch_site == "cross-site":
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Cross-site request blocked."},
            )
        candidate_origin = origin if (origin and origin != "null") else referer_origin
        if candidate_origin and not _is_origin_allowed(candidate_origin, request):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Cross-origin request blocked."},
            )
        if origin == "null":
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Cross-origin request blocked."},
            )

    # Reject unauthorized preflight requests cleanly without wildcard CORS
    if request.method == "OPTIONS":
        if origin and not _is_origin_allowed(origin, request):
            return PlainTextResponse("Forbidden", status_code=status.HTTP_403_FORBIDDEN)
        preflight = PlainTextResponse("", status_code=204)
        if origin:
            preflight.headers["Access-Control-Allow-Origin"] = origin
            preflight.headers["Access-Control-Allow-Credentials"] = "true"
            preflight.headers["Access-Control-Allow-Methods"] = "GET,POST,PATCH,DELETE,OPTIONS"
            preflight.headers["Access-Control-Allow-Headers"] = "Content-Type"
            preflight.headers["Vary"] = "Origin"
        return preflight

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = CSP_HEADER
    if origin and _is_origin_allowed(origin, request):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"
    return response


@app.exception_handler(Exception)
async def global_exception_handler(_request: Request, exc: Exception):
    log.exception("Unhandled error: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error."},
    )


app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(auth_router)
app.include_router(api_router)
app.include_router(views_router)


@app.get("/healthz", response_class=PlainTextResponse)
def healthz():
    # Zero auth, zero DB queries, responds immediately from memory even if DB is down
    return PlainTextResponse("ok", status_code=200)
