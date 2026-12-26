"""REST JSON API and WebSocket log streaming backed by Neon Postgres and /tmp/bots."""

import asyncio
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from croniter import croniter
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.auth import get_current_user
from app.config import get_settings
from app.db import db
from app.git_sync import commit_file_to_repo, delete_file_from_repo
from app.manager import manager
from app.models import Bot, Schedule, User, new_bot_id
from app.security import (
    calculate_dir_size,
    decode_access_token,
    enforce_disk_quota,
    get_bot_dir,
    mask_value,
    resolve_safe_path,
    safe_extract_zip,
    sanitize_error,
    validate_bot_name,
    validate_entrypoint,
    validate_env_key,
)

settings = get_settings()
router = APIRouter(tags=["api"])


class BotCreate(BaseModel):
    name: str
    entrypoint: str = "main.py"
    auto_restart: bool = True
    max_restarts: int = Field(default=10, ge=0, le=100)
    cpu_limit: float = Field(default=80.0, ge=5.0, le=400.0)
    ram_limit: int = Field(default=256, ge=32, le=16384)


class BotUpdate(BaseModel):
    name: Optional[str] = None
    entrypoint: Optional[str] = None
    auto_restart: Optional[bool] = None
    max_restarts: Optional[int] = Field(default=None, ge=0, le=100)
    cpu_limit: Optional[float] = Field(default=None, ge=5.0, le=400.0)
    ram_limit: Optional[int] = Field(default=None, ge=32, le=16384)


class EnvPayload(BaseModel):
    key: str
    value: str


class FileContentPayload(BaseModel):
    path: str
    content: str


class SchedulePayload(BaseModel):
    action: str
    cron: str
    enabled: bool = True


class ScheduleToggle(BaseModel):
    enabled: bool


def _require_writable_db():
    if not db.is_ready or not db.pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (panel is in read-only mode).",
        )
    return db.pool


async def _owned_bot(bot_id: str, user: User) -> Bot:
    pool = _require_writable_db()
    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM bots WHERE id = $1;", bot_id)
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    if not row or int(row["user_id"]) != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bot not found.")
    return Bot.from_record(row)


def _serialize_bot(bot: Bot) -> dict:
    stats = manager.get_stats(bot.id)
    bot_dir = get_bot_dir(bot.id)
    disk_bytes = calculate_dir_size(bot_dir) if bot_dir.exists() else 0
    return {
        "id": bot.id,
        "name": bot.name,
        "status": "running" if stats["running"] else bot.status,
        "entrypoint": bot.entrypoint,
        "created_at": bot.created_at.isoformat() if bot.created_at else "",
        "auto_restart": bot.auto_restart,
        "max_restarts": bot.max_restarts,
        "cpu_limit": bot.cpu_limit,
        "ram_limit": bot.ram_limit,
        "restart_count": bot.restart_count,
        "last_exit_code": bot.last_exit_code,
        "crash_loop": bot.crash_loop,
        "disk_mb": round(disk_bytes / (1024 * 1024), 2),
        **stats,
    }


async def _upsert_bot_file_db(bot_id: str, rel_path: str, size: int, content_text: str) -> None:
    pool = _require_writable_db()
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO bot_files (bot_id, path, size, content, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (bot_id, path) DO UPDATE
            SET size = EXCLUDED.size, content = EXCLUDED.content, updated_at = NOW();
            """,
            bot_id,
            rel_path,
            size,
            content_text,
        )


@router.get("/activity")
async def recent_activity(user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT l.id, l.bot_id, b.name AS bot_name, l.level, l.message, l.created_at
            FROM logs l
            JOIN bots b ON b.id = l.bot_id
            WHERE b.user_id = $1
            ORDER BY l.created_at DESC
            LIMIT 25;
            """,
            user.id,
        )
    return [
        {
            "id": int(r["id"]),
            "bot_id": str(r["bot_id"]),
            "bot_name": str(r["bot_name"]),
            "level": str(r["level"]),
            "message": str(r["message"]),
            "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]


@router.get("/bots")
async def list_bots(user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT * FROM bots WHERE user_id = $1 ORDER BY created_at DESC;",
            user.id,
        )
    return [_serialize_bot(Bot.from_record(r)) for r in rows]


@router.post("/bots", status_code=status.HTTP_201_CREATED)
async def create_bot(payload: BotCreate, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    name = validate_bot_name(payload.name)
    entrypoint = validate_entrypoint(payload.entrypoint or "main.py")
    bot_id = new_bot_id()

    bot_dir = get_bot_dir(bot_id)
    resolve_safe_path(bot_dir, entrypoint)
    bot_dir.mkdir(parents=True, exist_ok=True)

    starter_code = (
        'import time\n'
        'print("\\x1b[32mBot started.\\x1b[0m", flush=True)\n'
        'while True:\n'
        '    time.sleep(10)\n'
    )
    main_py = bot_dir / "main.py"
    main_py.write_text(starter_code, encoding="utf-8")
    starter_bytes = starter_code.encode("utf-8")

    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO bots (id, user_id, name, status, entrypoint, auto_restart, max_restarts, cpu_limit, ram_limit)
                VALUES ($1, $2, $3, 'stopped', $4, $5, $6, $7, $8)
                RETURNING *;
                """,
                bot_id,
                user.id,
                name,
                entrypoint,
                payload.auto_restart,
                payload.max_restarts,
                payload.cpu_limit,
                payload.ram_limit,
            )
            await conn.execute(
                """
                INSERT INTO bot_files (bot_id, path, size, content, updated_at)
                VALUES ($1, 'main.py', $2, $3, NOW())
                ON CONFLICT (bot_id, path) DO UPDATE
                SET size = EXCLUDED.size, content = EXCLUDED.content, updated_at = NOW();
                """,
                bot_id,
                len(starter_bytes),
                starter_code,
            )
            await conn.execute(
                "INSERT INTO logs (bot_id, level, message) VALUES ($1, 'SYSTEM', $2);",
                bot_id,
                f"Created bot workspace {name}.",
            )
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    asyncio.create_task(commit_file_to_repo(bot_id, "main.py", starter_bytes, f"Initialize {name}/main.py"))
    return _serialize_bot(Bot.from_record(row))


@router.get("/bots/{bot_id}")
async def get_bot(bot_id: str, user: User = Depends(get_current_user)):
    return _serialize_bot(await _owned_bot(bot_id, user))


@router.patch("/bots/{bot_id}")
async def update_bot(bot_id: str, payload: BotUpdate, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    data = payload.model_dump(exclude_unset=True)
    name = validate_bot_name(data["name"]) if data.get("name") is not None else bot.name
    entrypoint = bot.entrypoint
    if data.get("entrypoint") is not None:
        entrypoint = validate_entrypoint(data["entrypoint"])
        resolve_safe_path(get_bot_dir(bot.id), entrypoint)
    auto_restart = bool(data["auto_restart"]) if "auto_restart" in data else bot.auto_restart
    max_restarts = data["max_restarts"] if data.get("max_restarts") is not None else bot.max_restarts
    cpu_limit = data["cpu_limit"] if data.get("cpu_limit") is not None else bot.cpu_limit
    ram_limit = data["ram_limit"] if data.get("ram_limit") is not None else bot.ram_limit

    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                UPDATE bots
                SET name = $2, entrypoint = $3, auto_restart = $4,
                    max_restarts = $5, cpu_limit = $6, ram_limit = $7
                WHERE id = $1
                RETURNING *;
                """,
                bot.id,
                name,
                entrypoint,
                auto_restart,
                max_restarts,
                cpu_limit,
                ram_limit,
            )
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database read-only.") from exc

    return _serialize_bot(Bot.from_record(row))


@router.delete("/bots/{bot_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_bot(bot_id: str, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    if manager.is_running(bot.id):
        await manager.stop_bot(bot.id, force=True, update_db=False)
    try:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM bots WHERE id = $1;", bot.id)
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database read-only.") from exc
    shutil.rmtree(get_bot_dir(bot.id), ignore_errors=True)


@router.post("/bots/{bot_id}/start")
async def start_bot(bot_id: str, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    try:
        await manager.start_bot(bot.id, reset_crashes=True)
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=sanitize_error(exc, "Cannot start bot.")) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sanitize_error(exc, "Entrypoint not found.")) from exc
    updated = await _owned_bot(bot.id, user)
    return _serialize_bot(updated)


@router.post("/bots/{bot_id}/stop")
async def stop_bot(bot_id: str, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    await manager.stop_bot(bot.id, force=False)
    updated = await _owned_bot(bot.id, user)
    return _serialize_bot(updated)


@router.post("/bots/{bot_id}/kill")
async def kill_bot(bot_id: str, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    await manager.stop_bot(bot.id, force=True)
    updated = await _owned_bot(bot.id, user)
    return _serialize_bot(updated)


@router.post("/bots/{bot_id}/restart")
async def restart_bot(bot_id: str, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    try:
        await manager.restart_bot(bot.id)
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=sanitize_error(exc, "Cannot restart bot.")) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sanitize_error(exc, "Entrypoint not found.")) from exc
    updated = await _owned_bot(bot.id, user)
    return _serialize_bot(updated)


@router.get("/bots/{bot_id}/stats")
async def bot_stats(bot_id: str, user: User = Depends(get_current_user)):
    bot = await _owned_bot(bot_id, user)
    return {
        "bot_id": bot.id,
        "status": "running" if manager.is_running(bot.id) else bot.status,
        "restart_count": bot.restart_count,
        "last_exit_code": bot.last_exit_code,
        "crash_loop": bot.crash_loop,
        **manager.get_stats(bot.id),
    }


@router.get("/bots/{bot_id}/env")
async def list_env(bot_id: str, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT key, value FROM bot_env WHERE bot_id = $1 ORDER BY key;", bot.id)
    return [{"key": str(r["key"]), "masked_value": mask_value(str(r["value"]))} for r in rows]


@router.get("/bots/{bot_id}/env/{key}/reveal")
async def reveal_env(bot_id: str, key: str, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        row = await conn.fetchrow("SELECT key, value FROM bot_env WHERE bot_id = $1 AND key = $2;", bot.id, key)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Env var not found.")
    return {"key": str(row["key"]), "value": str(row["value"])}


@router.post("/bots/{bot_id}/env")
async def upsert_env(bot_id: str, payload: EnvPayload, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    key = validate_env_key(payload.key)
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO bot_env (bot_id, key, value)
                VALUES ($1, $2, $3)
                ON CONFLICT (bot_id, key) DO UPDATE SET value = EXCLUDED.value;
                """,
                bot.id,
                key,
                payload.value,
            )
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database read-only.") from exc
    return {"key": key, "masked_value": mask_value(payload.value)}


@router.delete("/bots/{bot_id}/env/{key}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_env(bot_id: str, key: str, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        res = await conn.execute("DELETE FROM bot_env WHERE bot_id = $1 AND key = $2;", bot.id, key)
    if res == "DELETE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Env var not found.")


@router.get("/bots/{bot_id}/schedules")
async def list_schedules(bot_id: str, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM schedules WHERE bot_id = $1 ORDER BY id;", bot.id)
    return [Schedule.from_record(r) for r in rows]


@router.post("/bots/{bot_id}/schedules", status_code=status.HTTP_201_CREATED)
async def create_schedule(bot_id: str, payload: SchedulePayload, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    action = payload.action.strip().lower()
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Action must be start, stop, or restart.")
    expr = payload.cron.strip()
    if not croniter.is_valid(expr):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid cron expression: {expr}")
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO schedules (bot_id, action, cron, enabled)
            VALUES ($1, $2, $3, $4)
            RETURNING *;
            """,
            bot.id,
            action,
            expr,
            payload.enabled,
        )
    return Schedule.from_record(row)


@router.patch("/bots/{bot_id}/schedules/{schedule_id}")
async def toggle_schedule(bot_id: str, schedule_id: int, payload: ScheduleToggle, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            UPDATE schedules SET enabled = $3
            WHERE id = $1 AND bot_id = $2
            RETURNING *;
            """,
            schedule_id,
            bot.id,
            payload.enabled,
        )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found.")
    return Schedule.from_record(row)


@router.delete("/bots/{bot_id}/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(bot_id: str, schedule_id: int, user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    async with pool.acquire() as conn:
        res = await conn.execute("DELETE FROM schedules WHERE id = $1 AND bot_id = $2;", schedule_id, bot.id)
    if res == "DELETE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found.")


@router.get("/bots/{bot_id}/files")
async def list_files(bot_id: str, path: Optional[str] = Query(default=None), user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    bot_dir = get_bot_dir(bot.id)
    bot_dir.mkdir(parents=True, exist_ok=True)

    if path:
        target = resolve_safe_path(bot_dir, path)
        rel = str(target.relative_to(bot_dir.resolve()))
        if target.exists() and target.is_file():
            return {"path": rel, "content": target.read_text(encoding="utf-8", errors="replace")}
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT content FROM bot_files WHERE bot_id = $1 AND path = $2;",
                bot.id,
                rel,
            )
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(row["content"] or ""), encoding="utf-8")
        return {"path": rel, "content": str(row["content"] or "")}

    files_map: dict[str, int] = {}
    for fpath in sorted(bot_dir.rglob("*")):
        rel = fpath.relative_to(bot_dir)
        if any(part in {".venv", ".py_packages", ".logs", "__pycache__"} for part in rel.parts) or not fpath.is_file():
            continue
        files_map[str(rel)] = fpath.stat().st_size

    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT path, size FROM bot_files WHERE bot_id = $1 ORDER BY path;", bot.id)
    for r in rows:
        files_map.setdefault(str(r["path"]), int(r["size"]))

    files = [{"path": p, "size": files_map[p]} for p in sorted(files_map.keys())]
    return {"files": files, "disk_bytes": calculate_dir_size(bot_dir), "quota_bytes": settings.max_bot_disk_bytes}


@router.get("/bots/{bot_id}/files/download")
async def download_file(bot_id: str, path: str = Query(...), user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    bot_dir = get_bot_dir(bot.id)
    target = resolve_safe_path(bot_dir, path)
    if not target.exists() or not target.is_file():
        rel = str(target.relative_to(bot_dir.resolve()))
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT content FROM bot_files WHERE bot_id = $1 AND path = $2;", bot.id, rel)
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(row["content"] or ""), encoding="utf-8")
    return FileResponse(path=target, filename=target.name, media_type="application/octet-stream")


@router.post("/bots/{bot_id}/files")
async def save_file(bot_id: str, payload: FileContentPayload, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    bot_dir = get_bot_dir(bot.id)
    target = resolve_safe_path(bot_dir, payload.path)
    data = payload.content.encode("utf-8")
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds upload limit.")
    enforce_disk_quota(bot_dir, len(data))

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    rel = str(target.relative_to(bot_dir.resolve()))
    await _upsert_bot_file_db(bot.id, rel, len(data), payload.content)
    await commit_file_to_repo(bot.id, rel, data, f"Save {bot.name}/{rel}")
    return {"path": rel, "size": len(data)}


@router.post("/bots/{bot_id}/files/upload")
async def upload_file(
    bot_id: str,
    file: UploadFile = File(...),
    target_path: Optional[str] = Form(default=None),
    user: User = Depends(get_current_user),
):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    bot_dir = get_bot_dir(bot.id)
    bot_dir.mkdir(parents=True, exist_ok=True)
    content = await file.read()
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Uploaded file too large.")
    enforce_disk_quota(bot_dir, len(content))

    filename = target_path.strip() if target_path and target_path.strip() else (file.filename or "upload.txt")
    if filename.lower().endswith(".zip"):
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False, dir="/tmp") as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)
        try:
            extracted = safe_extract_zip(tmp_path, bot_dir)
            for rel in extracted:
                fpath = bot_dir / rel
                raw_bytes = fpath.read_bytes()
                text_val = raw_bytes.decode("utf-8", errors="replace") if b"\x00" not in raw_bytes else ""
                await _upsert_bot_file_db(bot.id, rel, len(raw_bytes), text_val)
                asyncio.create_task(commit_file_to_repo(bot.id, rel, raw_bytes, f"Upload {bot.name}/{rel}"))
            return {"extracted": extracted, "count": len(extracted)}
        finally:
            tmp_path.unlink(missing_ok=True)

    target = resolve_safe_path(bot_dir, filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    rel = str(target.relative_to(bot_dir.resolve()))
    text_val = content.decode("utf-8", errors="replace") if b"\x00" not in content else ""
    await _upsert_bot_file_db(bot.id, rel, len(content), text_val)
    await commit_file_to_repo(bot.id, rel, content, f"Upload {bot.name}/{rel}")
    return {"path": rel, "size": len(content)}


@router.post("/bots/{bot_id}/files/install")
async def install_deps(bot_id: str, user: User = Depends(get_current_user)):
    _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    try:
        exit_code = await manager.install_requirements_offline(bot.id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=sanitize_error(exc, "requirements.txt not found.")) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sanitize_error(exc, "Dependency install failed.")) from exc
    return {"ok": exit_code == 0, "exit_code": exit_code}


@router.delete("/bots/{bot_id}/files", status_code=status.HTTP_204_NO_CONTENT)
async def delete_file(bot_id: str, path: str = Query(...), user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    bot = await _owned_bot(bot_id, user)
    bot_dir = get_bot_dir(bot.id)
    target = resolve_safe_path(bot_dir, path)
    rel = str(target.relative_to(bot_dir.resolve()))
    existed_disk = target.exists() and target.is_file()
    if existed_disk:
        target.unlink()
    async with pool.acquire() as conn:
        res = await conn.execute("DELETE FROM bot_files WHERE bot_id = $1 AND path = $2;", bot.id, rel)
    if not existed_disk and res == "DELETE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    asyncio.create_task(delete_file_from_repo(bot.id, rel))


@router.get("/bots/{bot_id}/logs/download")
async def download_logs(bot_id: str, user: User = Depends(get_current_user)):
    bot = await _owned_bot(bot_id, user)
    log_file = manager.get_log_file(bot.id)
    if not log_file.exists():
        return PlainTextResponse(
            "",
            media_type="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{bot.name}.log.txt"'},
        )
    return FileResponse(path=log_file, filename=f"{bot.name}.log.txt", media_type="text/plain")


@router.get("/security/audit")
async def security_audit_logs(_user: User = Depends(get_current_user)):
    pool = _require_writable_db()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT id, event_type, actor, ip, device, detail, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 50;"
        )
    return [
        {
            "id": int(r["id"]),
            "event_type": str(r["event_type"]),
            "actor": str(r["actor"]),
            "ip": str(r["ip"]),
            "device": str(r["device"]),
            "detail": str(r["detail"]),
            "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]


def _is_ws_origin_allowed(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin", "").strip().rstrip("/").lower()
    if not origin or origin == "null":
        return False
    if settings.allowed_origins_list:
        return origin in [o.lower() for o in settings.allowed_origins_list]
    host = (websocket.headers.get("x-forwarded-host") or websocket.headers.get("host") or "").split(",")[0].strip().lower()
    if not host:
        return False
    return origin in {f"https://{host}", f"http://{host}"}


@router.websocket("/bots/{bot_id}/logs")
async def stream_logs(websocket: WebSocket, bot_id: str):
    if not _is_ws_origin_allowed(websocket) or "token" in websocket.query_params:
        await websocket.close(code=1008)
        return
    token = websocket.cookies.get(settings.cookie_name)
    if not token:
        await websocket.close(code=1008)
        return
    try:
        user_id = int(decode_access_token(token).get("sub", 0))
    except HTTPException:
        await websocket.close(code=1008)
        return

    if not db.is_ready or not db.pool:
        await websocket.close(code=1013)
        return

    try:
        async with db.pool.acquire() as conn:
            owner_id = await conn.fetchval("SELECT user_id FROM bots WHERE id = $1;", bot_id)
        if owner_id is None or int(owner_id) != user_id:
            await websocket.close(code=1008)
            return
    except Exception:
        await websocket.close(code=1013)
        return

    await websocket.accept()
    for line in manager.tail_logs(bot_id, limit=settings.log_tail_lines):
        await websocket.send_text(line)

    queue = manager.subscribe(bot_id)
    try:
        while True:
            try:
                line = await asyncio.wait_for(queue.get(), timeout=20.0)
                await websocket.send_text(line)
            except asyncio.TimeoutError:
                await websocket.send_text("")
    except WebSocketDisconnect:
        pass
    finally:
        manager.unsubscribe(bot_id, queue)
