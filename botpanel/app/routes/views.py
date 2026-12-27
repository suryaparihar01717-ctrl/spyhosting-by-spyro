"""Jinja2 + HTMX server-rendered HTML views backed by asyncpg."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.auth import get_maintenance_state, get_optional_user
from app.config import get_settings
from app.db import db
from app.manager import manager
from app.models import Bot, Schedule, User
from app.security import calculate_dir_size, create_math_challenge, get_bot_dir, mask_value

settings = get_settings()
templates = Jinja2Templates(directory="app/templates")
router = APIRouter(tags=["views"])


def _format_uptime(seconds: int) -> str:
    if seconds <= 0:
        return "-"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins}m"
    if mins:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def _bot_vm(bot: Bot) -> dict:
    stats = manager.get_stats(bot.id)
    bot_dir = get_bot_dir(bot.id)
    disk_bytes = calculate_dir_size(bot_dir) if bot_dir.exists() else 0
    return {
        "id": bot.id,
        "name": bot.name,
        "status": "running" if stats["running"] else bot.status,
        "entrypoint": bot.entrypoint,
        "auto_restart": bot.auto_restart,
        "max_restarts": bot.max_restarts,
        "cpu_limit": bot.cpu_limit,
        "ram_limit": bot.ram_limit,
        "restart_count": bot.restart_count,
        "last_exit_code": bot.last_exit_code,
        "crash_loop": bot.crash_loop,
        "vcode_id": bot.vcode_id,
        "owner_name": bot.owner_name,
        "disk_mb": round(disk_bytes / (1024 * 1024), 2),
        "uptime": _format_uptime(stats["uptime_seconds"]),
        "cpu_percent": stats["cpu_percent"],
        "ram_mb": stats["ram_mb"],
        "pid": stats["pid"],
    }


async def _fetch_user_bots(user: User) -> list[Bot]:
    if not db.is_ready or not db.pool:
        return []
    try:
        async with db.pool.acquire() as conn:
            if user.role == "admin":
                rows = await conn.fetch(
                    "SELECT b.*, v.vname AS owner_name FROM bots b LEFT JOIN v_codes v ON v.id = b.vcode_id ORDER BY b.created_at DESC;"
                )
            else:
                rows = await conn.fetch(
                    "SELECT b.*, v.vname AS owner_name FROM bots b LEFT JOIN v_codes v ON v.id = b.vcode_id WHERE b.vcode_id = $1 ORDER BY b.created_at DESC;",
                    user.vcode_id,
                )
        return [Bot.from_record(r) for r in rows]
    except Exception as exc:
        db.mark_degraded(exc)
        return []


async def _common_ctx(request: Request, user: User, nav: str, crumb: str) -> dict:
    bots = await _fetch_user_bots(user)
    items = [_bot_vm(b) for b in bots]
    running = sum(1 for b in items if b["status"] == "running")
    crashed = sum(1 for b in items if b["status"] in {"crashed", "crash_loop"})
    uptime_pct = round((running / len(items)) * 100) if items else 0
    return {
        "request": request,
        "user": user,
        "is_admin": user.role == "admin",
        "bots": items,
        "running_count": running,
        "stopped_count": len(items) - running,
        "crashed_count": crashed,
        "uptime_pct": uptime_pct,
        "max_bots": user.max_bots if (user.role == "vuser" and user.max_bots) else settings.max_bots,
        "active_nav": nav,
        "breadcrumb": crumb,
        "app_name": settings.app_name,
        "db_read_only": db.read_only,
    }


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    error: str | None = None,
    mode: str = "admin",
    user: User | None = Depends(get_optional_user),
):
    if user:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    challenge = None if settings.turnstile_enabled else create_math_challenge()
    maint, maint_msg = await get_maintenance_state()
    safe_error = (error or "").strip()[:140] or None
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": safe_error,
            "mode": "vcode" if mode == "vcode" else "admin",
            "app_name": settings.app_name,
            "db_read_only": db.read_only,
            "maintenance_mode": maint,
            "maintenance_message": maint_msg,
            "turnstile_site_key": settings.turnstile_site_key_clean if settings.turnstile_enabled else "",
            "challenge_token": challenge["token"] if challenge else "",
            "challenge_prompt": challenge["prompt"] if challenge else "",
            "two_factor_enabled": settings.two_factor_enabled,
        },
    )


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, user: User | None = Depends(get_optional_user)):
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    ctx = await _common_ctx(request, user, "overview", "Overview")
    activity: list[dict] = []
    if db.is_ready and db.pool:
        try:
            async with db.pool.acquire() as conn:
                if user.role == "admin":
                    rows = await conn.fetch(
                        """
                        SELECT b.name AS bot_name, l.level, l.message, l.created_at
                        FROM logs l
                        JOIN bots b ON b.id = l.bot_id
                        ORDER BY l.created_at DESC
                        LIMIT 12;
                        """
                    )
                else:
                    rows = await conn.fetch(
                        """
                        SELECT b.name AS bot_name, l.level, l.message, l.created_at
                        FROM logs l
                        JOIN bots b ON b.id = l.bot_id
                        WHERE b.vcode_id = $1
                        ORDER BY l.created_at DESC
                        LIMIT 12;
                        """,
                        user.vcode_id,
                    )
            activity = [
                {
                    "bot_name": str(r["bot_name"]),
                    "level": str(r["level"]),
                    "message": str(r["message"]),
                    "time": r["created_at"].strftime("%H:%M:%S"),
                }
                for r in rows
            ]
        except Exception as exc:
            db.mark_degraded(exc)
            ctx["db_read_only"] = True

    ctx["activity"] = activity
    return templates.TemplateResponse("dashboard.html", ctx)


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request, user: User | None = Depends(get_optional_user)):
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    ctx = await _common_ctx(request, user, "admin", "Admin & Access")
    return templates.TemplateResponse("admin.html", ctx)


@router.get("/partials/bot-rows", response_class=HTMLResponse)
async def bot_rows_partial(request: Request, user: User | None = Depends(get_optional_user)):
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    bots = await _fetch_user_bots(user)
    return templates.TemplateResponse(
        "partials/bot_rows.html",
        {"request": request, "bots": [_bot_vm(b) for b in bots], "is_admin": user.role == "admin"},
    )


@router.get("/bots-ui/{bot_id}", response_class=HTMLResponse)
async def bot_detail(
    bot_id: str,
    request: Request,
    tab: str = "console",
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if not db.is_ready or not db.pool:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    try:
        async with db.pool.acquire() as conn:
            if user.role == "admin":
                bot_row = await conn.fetchrow(
                    "SELECT b.*, v.vname AS owner_name FROM bots b LEFT JOIN v_codes v ON v.id = b.vcode_id WHERE b.id = $1;",
                    bot_id,
                )
            else:
                bot_row = await conn.fetchrow(
                    "SELECT b.*, v.vname AS owner_name FROM bots b LEFT JOIN v_codes v ON v.id = b.vcode_id WHERE b.id = $1 AND b.vcode_id = $2;",
                    bot_id,
                    user.vcode_id,
                )
            if not bot_row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bot not found.")
            env_rows = await conn.fetch(
                "SELECT key, value FROM bot_env WHERE bot_id = $1 ORDER BY key;",
                bot_id,
            )
            sched_rows = await conn.fetch(
                "SELECT * FROM schedules WHERE bot_id = $1 ORDER BY id;",
                bot_id,
            )
            db_files = await conn.fetch(
                "SELECT path, size FROM bot_files WHERE bot_id = $1 ORDER BY path;",
                bot_id,
            )
    except HTTPException:
        raise
    except Exception as exc:
        db.mark_degraded(exc)
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    bot = Bot.from_record(bot_row)
    bot_dir = get_bot_dir(bot.id)
    files_map: dict[str, int] = {}
    if bot_dir.exists():
        for fpath in sorted(bot_dir.rglob("*")):
            rel = fpath.relative_to(bot_dir)
            if any(part in {".venv", ".py_packages", ".logs", "__pycache__"} for part in rel.parts) or not fpath.is_file():
                continue
            files_map[str(rel)] = fpath.stat().st_size
    for fr in db_files:
        files_map.setdefault(str(fr["path"]), int(fr["size"]))

    files = [{"path": p, "size": files_map[p]} for p in sorted(files_map.keys())]
    ctx = await _common_ctx(request, user, "bots", f"Bots / {bot.name}")
    ctx.update(
        {
            "bot": _bot_vm(bot),
            "files": files,
            "envs": [{"key": str(e["key"]), "masked_value": mask_value(str(e["value"]))} for e in env_rows],
            "schedules": [Schedule.from_record(s) for s in sched_rows],
            "active_tab": tab if tab in {"console", "files", "env", "settings"} else "console",
        }
    )
    return templates.TemplateResponse("bot_detail.html", ctx)
