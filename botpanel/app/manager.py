"""Subprocess manager, /var/log/bots rotation, psutil RAM watchdog, boot restore, and Telegram crash alerts."""

import asyncio
import logging
import os
import signal
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

import psutil
from croniter import croniter

from app.config import get_settings
from app.db import db
from app.git_sync import restore_repo_into_bots_dir, send_telegram_alert
from app.security import BLOCKED_ENV_KEYS, ENV_KEY_RE, get_bot_dir, redact_secrets, resolve_safe_path

settings = get_settings()
panel_log = logging.getLogger("botpanel.manager")
RING_BUFFER_SIZE = 5000


@dataclass
class ManagedProcess:
    bot_id: str
    bot_name: str
    process: asyncio.subprocess.Process
    log_task: asyncio.Task
    started_at: float = field(default_factory=time.time)
    stopping_manually: bool = False
    cpu_breaches: int = 0
    ram_breaches: int = 0
    last_soft_warn_at: float = 0.0
    secret_values: list[str] = field(default_factory=list)


class ProcessManager:
    def __init__(self) -> None:
        self._procs: dict[str, ManagedProcess] = {}
        self._ring_buffers: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=RING_BUFFER_SIZE))
        self._subscribers: dict[str, set[asyncio.Queue[str]]] = defaultdict(set)
        self._crash_times: dict[str, deque[float]] = defaultdict(deque)
        self._next_restart_at: dict[str, float] = {}
        self._last_cron_minute: dict[str, str] = {}
        self._loggers: dict[str, logging.Logger] = {}
        self._watchdog_task: asyncio.Task | None = None
        self._stopping = False
        self._last_db_retry_at: float = 0.0
        self._last_container_soft_warn_at: float = 0.0

    def _get_bot_logger(self, bot_id: str) -> tuple[logging.Logger, Path]:
        settings.logs_dir.mkdir(parents=True, exist_ok=True)
        safe_id = Path(bot_id).name
        log_file = settings.logs_dir / f"{safe_id}.log"
        if bot_id not in self._loggers:
            logger = logging.getLogger(f"bot.{bot_id}")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            if not logger.handlers:
                handler = RotatingFileHandler(
                    log_file,
                    maxBytes=settings.log_max_bytes,
                    backupCount=settings.log_backup_count,
                    encoding="utf-8",
                )
                handler.setFormatter(logging.Formatter("%(message)s"))
                logger.addHandler(handler)
            self._loggers[bot_id] = logger
        return self._loggers[bot_id], log_file

    def get_log_file(self, bot_id: str) -> Path:
        _logger, log_file = self._get_bot_logger(bot_id)
        return log_file

    def tail_logs(self, bot_id: str, limit: int = 500) -> list[str]:
        ring = self._ring_buffers.get(bot_id)
        if ring and len(ring) > 0:
            return list(ring)[-limit:]
        log_file = self.get_log_file(bot_id)
        if not log_file.exists():
            return []
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                lines = deque(fh, maxlen=RING_BUFFER_SIZE)
            cleaned = [line.rstrip("\n") for line in lines]
            self._ring_buffers[bot_id].extend(cleaned)
            return cleaned[-limit:]
        except OSError:
            return []

    def subscribe(self, bot_id: str) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=1000)
        self._subscribers[bot_id].add(queue)
        return queue

    def unsubscribe(self, bot_id: str, queue: asyncio.Queue[str]) -> None:
        self._subscribers[bot_id].discard(queue)

    async def _persist_log_entry(self, bot_id: str, level: str, message: str) -> None:
        if not db.is_ready or not db.pool:
            return
        try:
            async with db.pool.acquire() as conn:
                await conn.execute(
                    "INSERT INTO logs (bot_id, level, message) VALUES ($1, $2, $3);",
                    bot_id,
                    level[:16],
                    message[:4000],
                )
        except Exception as exc:
            panel_log.debug("Skipping DB log persist: %s", exc)

    def _emit_log(
        self,
        bot_id: str,
        raw_message: str,
        level: str = "INFO",
        secrets: list[str] | None = None,
        wrap_meta: bool = True,
    ) -> None:
        safe_msg = redact_secrets(raw_message.rstrip("\r\n"), secrets or [])
        if wrap_meta:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            line = f"[{stamp}] [{level}] {safe_msg}"
        else:
            line = safe_msg

        self._ring_buffers[bot_id].append(line)
        logger, _path = self._get_bot_logger(bot_id)
        logger.info(line)

        dead: list[asyncio.Queue[str]] = []
        for q in self._subscribers[bot_id]:
            try:
                q.put_nowait(line)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self._subscribers[bot_id].discard(q)

        if wrap_meta and level in {"ERROR", "WARN", "SYSTEM"} and db.is_ready:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self._persist_log_entry(bot_id, level, safe_msg))
            except RuntimeError:
                pass

    def _has_local_wheels(self) -> bool:
        return settings.wheels_dir.is_dir() and any(settings.wheels_dir.glob("*.whl"))

    async def install_requirements_offline(self, bot_id: str) -> int:
        """Install requirements strictly from prebuilt /app/wheels (zero runtime network downloads)."""
        bot_dir = get_bot_dir(bot_id)
        req_file = resolve_safe_path(bot_dir, "requirements.txt")
        if not req_file.exists():
            raise FileNotFoundError("requirements.txt not found in bot workspace.")

        if not self._has_local_wheels():
            msg = (
                "Runtime pip network downloads are disabled on Render. "
                "Add packages to Dockerfile or pre-build .whl files into /app/wheels."
            )
            self._emit_log(bot_id, msg, "WARN")
            raise RuntimeError(msg)

        pkg_dir = bot_dir / ".py_packages"
        if os.path.lexists(pkg_dir) and os.path.islink(pkg_dir):
            raise RuntimeError("Unsafe symbolic link detected on .py_packages.")
        pkg_dir.mkdir(parents=True, exist_ok=True)
        self._emit_log(bot_id, "Installing dependencies offline from /app/wheels...", "SYSTEM")
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(settings.wheels_dir),
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--target",
            str(pkg_dir),
            "-r",
            str(req_file),
            cwd=str(bot_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None
        async for raw in proc.stdout:
            self._emit_log(bot_id, raw.decode("utf-8", errors="replace"), wrap_meta=False)
        code = await proc.wait()
        self._emit_log(
            bot_id,
            f"Offline wheel install finished (exit code {code}).",
            "SYSTEM" if code == 0 else "ERROR",
        )
        return code

    def is_running(self, bot_id: str) -> bool:
        managed = self._procs.get(bot_id)
        return managed is not None and managed.process.returncode is None

    def running_count(self) -> int:
        return sum(1 for mp in self._procs.values() if mp.process.returncode is None)

    async def restore_all_bot_files(self) -> None:
        """Boot step (d): restore FILES_REPO into /tmp/bots, overlay DB bot_files, install offline wheels."""
        settings.ensure_dirs()
        await restore_repo_into_bots_dir(settings.bots_dir)

        if not db.is_ready or not db.pool:
            return

        try:
            async with db.pool.acquire() as conn:
                bot_rows = await conn.fetch("SELECT id, name FROM bots;")
                file_rows = await conn.fetch("SELECT bot_id, path, content FROM bot_files;")
        except Exception as exc:
            db.mark_degraded(exc)
            return

        files_by_bot: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for row in file_rows:
            files_by_bot[str(row["bot_id"])].append((str(row["path"]), str(row["content"] or "")))

        has_wheels = self._has_local_wheels()
        for bot_row in bot_rows:
            bot_id = str(bot_row["id"])
            bot_dir = get_bot_dir(bot_id)
            bot_dir.mkdir(parents=True, exist_ok=True)
            for rel_path, content in files_by_bot.get(bot_id, []):
                if not content and (bot_dir / rel_path).exists():
                    continue
                try:
                    target = resolve_safe_path(bot_dir, rel_path)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                except Exception as exc:
                    panel_log.warning("Failed restoring file %s for bot %s: %s", rel_path, bot_id, exc)

            if has_wheels and (bot_dir / "requirements.txt").exists():
                try:
                    await self.install_requirements_offline(bot_id)
                except Exception as exc:
                    panel_log.warning("Offline wheel restore skipped for bot %s: %s", bot_id, exc)

    async def relaunch_running_bots(self) -> None:
        """Boot step (e): transition rows marked 'running' -> 'restarting' and relaunch once within MAX_BOTS."""
        if not db.is_ready or not db.pool:
            return

        try:
            async with db.pool.acquire() as conn:
                rows = await conn.fetch(
                    "SELECT id, name FROM bots WHERE status = 'running' ORDER BY started_at ASC NULLS LAST;"
                )
                if not rows:
                    return
                await conn.execute(
                    "UPDATE bots SET status = 'restarting', pid = NULL WHERE status = 'running';"
                )
        except Exception as exc:
            db.mark_degraded(exc)
            return

        launched = 0
        for row in rows:
            bot_id = str(row["id"])
            bot_name = str(row["name"])
            if launched >= settings.max_bots:
                self._emit_log(
                    bot_id,
                    f"Skipped boot relaunch for {bot_name}: MAX_BOTS={settings.max_bots} reached.",
                    "WARN",
                )
                await self._mark_bot_status(bot_id, "stopped")
                continue
            try:
                await self.start_bot(bot_id, reset_crashes=False)
                launched += 1
            except Exception as exc:
                self._emit_log(bot_id, f"Boot relaunch failed: {exc}", "ERROR")
                await self._mark_bot_status(bot_id, "crashed")

    async def _mark_bot_status(self, bot_id: str, status_val: str) -> None:
        if not db.is_ready or not db.pool:
            return
        try:
            async with db.pool.acquire() as conn:
                await conn.execute(
                    "UPDATE bots SET status = $2, pid = NULL WHERE id = $1;",
                    bot_id,
                    status_val,
                )
        except Exception as exc:
            db.mark_degraded(exc)

    async def start_bot(self, bot_id: str, reset_crashes: bool = False) -> None:
        if self.is_running(bot_id):
            raise RuntimeError("Bot is already running.")
        if self.running_count() >= settings.max_bots:
            raise RuntimeError(
                f"Concurrent bot cap reached (MAX_BOTS={settings.max_bots}). Stop the running bot first."
            )
        if not db.is_ready or not db.pool:
            raise RuntimeError("Database unavailable (read-only mode). Cannot start bot.")

        try:
            async with db.pool.acquire() as conn:
                bot_row = await conn.fetchrow("SELECT * FROM bots WHERE id = $1;", bot_id)
                if not bot_row:
                    raise KeyError("Bot not found.")
                env_rows = await conn.fetch("SELECT key, value FROM bot_env WHERE bot_id = $1;", bot_id)
                file_rows = await conn.fetch(
                    "SELECT path, content FROM bot_files WHERE bot_id = $1;",
                    bot_id,
                )
        except (KeyError, RuntimeError):
            raise
        except Exception as exc:
            db.mark_degraded(exc)
            raise RuntimeError("Database unavailable (read-only mode).") from exc

        entrypoint = str(bot_row["entrypoint"])
        bot_name = str(bot_row["name"])
        env_map = {str(r["key"]): str(r["value"]) for r in env_rows}
        secret_vals = list(env_map.values())

        if reset_crashes:
            self._crash_times[bot_id].clear()
            self._next_restart_at.pop(bot_id, None)

        bot_dir = get_bot_dir(bot_id)
        bot_dir.mkdir(parents=True, exist_ok=True)
        for frow in file_rows:
            rel_path = str(frow["path"])
            target = resolve_safe_path(bot_dir, rel_path)
            if not target.exists() and frow["content"]:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(str(frow["content"]), encoding="utf-8")

        entry_path = resolve_safe_path(bot_dir, entrypoint)
        if not entry_path.exists():
            raise FileNotFoundError(f"Entrypoint '{entrypoint}' not found.")

        pkg_dir = bot_dir / ".py_packages"
        python_path_parts = [str(bot_dir)]
        if pkg_dir.exists():
            python_path_parts.insert(0, str(pkg_dir))

        safe_env_map = {
            k: v
            for k, v in env_map.items()
            if ENV_KEY_RE.match(k) and k.upper() not in BLOCKED_ENV_KEYS and "\x00" not in v
        }

        clean_env = {
            **safe_env_map,
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "TEMP": "/tmp",
            "TMP": "/tmp",
            "PYTHONPATH": ":".join(python_path_parts),
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "FORCE_COLOR": "1",
            "TERM": "xterm-256color",
        }

        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-u",
            str(entry_path),
            cwd=str(bot_dir),
            env=clean_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            preexec_fn=os.setsid,
        )

        try:
            async with db.pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE bots
                    SET status = 'running',
                        pid = $2,
                        started_at = NOW(),
                        crash_loop = CASE WHEN $3 THEN FALSE ELSE crash_loop END
                    WHERE id = $1;
                    """,
                    bot_id,
                    proc.pid,
                    reset_crashes,
                )
        except Exception as exc:
            db.mark_degraded(exc)

        self._emit_log(bot_id, f"Started {entrypoint} (PID {proc.pid}).", "SYSTEM", secret_vals)
        log_task = asyncio.create_task(self._pump_stdout(bot_id, proc, secret_vals))
        self._procs[bot_id] = ManagedProcess(
            bot_id=bot_id,
            bot_name=bot_name,
            process=proc,
            log_task=log_task,
            secret_values=secret_vals,
        )

    async def _pump_stdout(self, bot_id: str, proc: asyncio.subprocess.Process, secrets: list[str]) -> None:
        assert proc.stdout is not None
        try:
            async for raw in proc.stdout:
                self._emit_log(bot_id, raw.decode("utf-8", errors="replace"), secrets=secrets, wrap_meta=False)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            self._emit_log(bot_id, f"Log stream error: {exc}", "ERROR", secrets)

    async def stop_bot(self, bot_id: str, force: bool = False, update_db: bool = True) -> int | None:
        managed = self._procs.get(bot_id)
        self._next_restart_at.pop(bot_id, None)

        if not managed or managed.process.returncode is not None:
            if update_db and db.is_ready and db.pool:
                try:
                    async with db.pool.acquire() as conn:
                        await conn.execute(
                            "UPDATE bots SET status = 'stopped', pid = NULL, started_at = NULL WHERE id = $1;",
                            bot_id,
                        )
                except Exception as exc:
                    db.mark_degraded(exc)
            return managed.process.returncode if managed else None

        managed.stopping_manually = True
        proc = managed.process
        sig = signal.SIGKILL if force else signal.SIGTERM
        self._emit_log(
            bot_id,
            f"Sending {'SIGKILL' if force else 'SIGTERM'} to PID {proc.pid}...",
            "SYSTEM",
            managed.secret_values,
        )
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill() if force else proc.terminate()

        if not force:
            try:
                await asyncio.wait_for(proc.wait(), timeout=settings.stop_timeout_seconds)
            except asyncio.TimeoutError:
                self._emit_log(
                    bot_id,
                    f"No exit after {settings.stop_timeout_seconds}s; sending SIGKILL.",
                    "WARN",
                    managed.secret_values,
                )
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    proc.kill()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
        else:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass

        if not managed.log_task.done():
            try:
                await asyncio.wait_for(managed.log_task, timeout=2.0)
            except asyncio.TimeoutError:
                managed.log_task.cancel()

        code = proc.returncode
        self._procs.pop(bot_id, None)
        if update_db and db.is_ready and db.pool:
            try:
                async with db.pool.acquire() as conn:
                    await conn.execute(
                        """
                        UPDATE bots
                        SET status = 'stopped', pid = NULL, started_at = NULL, last_exit_code = $2
                        WHERE id = $1;
                        """,
                        bot_id,
                        code,
                    )
            except Exception as exc:
                db.mark_degraded(exc)
        self._emit_log(bot_id, f"Stopped cleanly (exit code {code}).", "SYSTEM", managed.secret_values)
        return code

    async def restart_bot(self, bot_id: str) -> None:
        await self.stop_bot(bot_id, force=False)
        await self.start_bot(bot_id, reset_crashes=True)

    def get_container_ram_mb(self) -> float:
        """Total RSS (MB) of the panel process and all its child processes."""
        try:
            me = psutil.Process(os.getpid())
            rss = me.memory_info().rss
            for child in me.children(recursive=True):
                try:
                    rss += child.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return round(rss / (1024 * 1024), 1)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return 0.0

    def get_stats(self, bot_id: str) -> dict:
        managed = self._procs.get(bot_id)
        if not managed or managed.process.returncode is not None:
            return {"running": False, "pid": None, "cpu_percent": 0.0, "ram_mb": 0.0, "uptime_seconds": 0}
        try:
            parent = psutil.Process(managed.process.pid)
            procs = [parent] + parent.children(recursive=True)
            cpu, rss = 0.0, 0
            for p in procs:
                try:
                    cpu += p.cpu_percent(interval=None)
                    rss += p.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return {
                "running": True,
                "pid": managed.process.pid,
                "cpu_percent": round(cpu, 1),
                "ram_mb": round(rss / (1024 * 1024), 1),
                "uptime_seconds": int(time.time() - managed.started_at),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return {"running": False, "pid": None, "cpu_percent": 0.0, "ram_mb": 0.0, "uptime_seconds": 0}

    def start_watchdog(self) -> None:
        if self._watchdog_task is None:
            self._stopping = False
            self._watchdog_task = asyncio.create_task(self._watchdog_loop())

    async def shutdown(self) -> None:
        """SIGTERM all running child process groups, wait up to 5s, SIGKILL stragglers."""
        self._stopping = True
        if self._watchdog_task:
            self._watchdog_task.cancel()
            try:
                await self._watchdog_task
            except asyncio.CancelledError:
                pass

        active = [
            (bot_id, mp)
            for bot_id, mp in list(self._procs.items())
            if mp.process.returncode is None
        ]
        for _bot_id, mp in active:
            mp.stopping_manually = True
            self._emit_log(
                mp.bot_id,
                f"Container shutting down; sending SIGTERM to PID {mp.process.pid}...",
                "SYSTEM",
                mp.secret_values,
            )
            try:
                os.killpg(os.getpgid(mp.process.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                mp.process.terminate()

        if active:
            deadline = time.monotonic() + settings.stop_timeout_seconds
            for _bot_id, mp in active:
                remaining = max(0.0, deadline - time.monotonic())
                if mp.process.returncode is None:
                    try:
                        await asyncio.wait_for(mp.process.wait(), timeout=remaining)
                    except asyncio.TimeoutError:
                        self._emit_log(
                            mp.bot_id,
                            "Shutdown grace period elapsed (5s); sending SIGKILL.",
                            "WARN",
                            mp.secret_values,
                        )
                        try:
                            os.killpg(os.getpgid(mp.process.pid), signal.SIGKILL)
                        except (ProcessLookupError, PermissionError, OSError):
                            mp.process.kill()
                        try:
                            await asyncio.wait_for(mp.process.wait(), timeout=1.0)
                        except asyncio.TimeoutError:
                            pass

        for bot_id, mp in list(self._procs.items()):
            if not mp.log_task.done():
                mp.log_task.cancel()
            self._procs.pop(bot_id, None)

        await db.close()

    async def _watchdog_loop(self) -> None:
        while not self._stopping:
            try:
                now = time.time()
                if not db.is_ready and now - self._last_db_retry_at >= 10.0:
                    self._last_db_retry_at = now
                    await db.try_reconnect()

                await self._check_processes()
                await self._check_restarts()
                await self._check_schedules()
            except Exception as exc:
                panel_log.exception("Watchdog error: %s", exc)
            await asyncio.sleep(2.0)

    async def _check_processes(self) -> None:
        now = time.time()
        container_ram_mb = self.get_container_ram_mb()

        if container_ram_mb >= settings.ram_soft_mb and container_ram_mb < settings.ram_hard_mb:
            if now - self._last_container_soft_warn_at >= 30.0:
                self._last_container_soft_warn_at = now
                panel_log.warning(
                    "Container memory soft limit reached: %.1f MB >= RAM_SOFT_MB (%d MB)",
                    container_ram_mb,
                    settings.ram_soft_mb,
                )
                for bot_id, mp in list(self._procs.items()):
                    if mp.process.returncode is None:
                        self._emit_log(
                            bot_id,
                            f"Memory soft warning: container RSS {container_ram_mb:.1f} MB >= {settings.ram_soft_mb} MB.",
                            "WARN",
                            mp.secret_values,
                        )

        if container_ram_mb >= settings.ram_hard_mb and self._procs:
            panel_log.error(
                "RAM_HARD_MB exceeded (%.1f MB >= %d MB); killing active bot(s).",
                container_ram_mb,
                settings.ram_hard_mb,
            )
            for bot_id, mp in list(self._procs.items()):
                if mp.process.returncode is not None:
                    continue
                reason = (
                    f"Hard memory kill: container RSS {container_ram_mb:.1f} MB exceeded "
                    f"RAM_HARD_MB ({settings.ram_hard_mb} MB)"
                )
                self._emit_log(bot_id, reason, "ERROR", mp.secret_values)
                await self.stop_bot(bot_id, force=False)
                await self._mark_hard_kill(bot_id, mp.bot_name, reason, -9, mp.secret_values)
            return

        for bot_id, managed in list(self._procs.items()):
            proc = managed.process
            if proc.returncode is not None:
                if managed.stopping_manually:
                    continue
                self._procs.pop(bot_id, None)
                await self._handle_crash(bot_id, proc.returncode, managed.secret_values, now)
                continue

            stats = self.get_stats(bot_id)
            if not stats["running"]:
                continue

            ram_limit = settings.ram_hard_mb
            cpu_limit = 95.0
            if db.is_ready and db.pool:
                try:
                    async with db.pool.acquire() as conn:
                        row = await conn.fetchrow(
                            "SELECT ram_limit, cpu_limit FROM bots WHERE id = $1;",
                            bot_id,
                        )
                    if row:
                        ram_limit = min(int(row["ram_limit"]), settings.ram_hard_mb)
                        cpu_limit = float(row["cpu_limit"])
                except Exception as exc:
                    db.mark_degraded(exc)

            if stats["ram_mb"] > ram_limit:
                managed.ram_breaches += 1
                if managed.ram_breaches >= 3:
                    reason = f"Bot RAM limit exceeded ({stats['ram_mb']} MB > {ram_limit} MB)"
                    self._emit_log(bot_id, reason, "ERROR", managed.secret_values)
                    await self.stop_bot(bot_id, force=False)
                    await self._mark_hard_kill(bot_id, managed.bot_name, reason, -9, managed.secret_values)
                    continue
            else:
                managed.ram_breaches = 0

            if stats["cpu_percent"] > cpu_limit:
                managed.cpu_breaches += 1
                if managed.cpu_breaches >= 10:
                    self._emit_log(
                        bot_id,
                        f"CPU limit exceeded ({stats['cpu_percent']}% > {cpu_limit}%). Stopping.",
                        "ERROR",
                        managed.secret_values,
                    )
                    await self.stop_bot(bot_id, force=False)
                    await self._handle_crash(bot_id, -9, managed.secret_values, now)
            else:
                managed.cpu_breaches = 0

    async def _mark_hard_kill(
        self,
        bot_id: str,
        bot_name: str,
        reason: str,
        exit_code: int,
        secrets: list[str],
    ) -> None:
        self._next_restart_at.pop(bot_id, None)
        if db.is_ready and db.pool:
            try:
                async with db.pool.acquire() as conn:
                    await conn.execute(
                        "UPDATE bots SET status = 'crashed', pid = NULL, started_at = NULL, last_exit_code = $2 WHERE id = $1;",
                        bot_id,
                        exit_code,
                    )
            except Exception as exc:
                db.mark_degraded(exc)

        tail = [redact_secrets(line, secrets) for line in self.tail_logs(bot_id, limit=15)]
        await send_telegram_alert(bot_name=bot_name, reason=reason, exit_code=exit_code, tail_lines=tail)

    async def _handle_crash(self, bot_id: str, exit_code: int | None, secrets: list[str], now: float) -> None:
        bucket = self._crash_times[bot_id]
        bucket.append(now)
        cutoff = now - settings.crash_loop_window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        in_crash_loop = len(bucket) >= settings.crash_loop_threshold
        if not db.is_ready or not db.pool:
            return

        try:
            async with db.pool.acquire() as conn:
                bot = await conn.fetchrow("SELECT * FROM bots WHERE id = $1;", bot_id)
                if not bot:
                    return
                bot_name = str(bot["name"])
                auto_restart = bool(bot["auto_restart"])
                restart_count = int(bot["restart_count"])
                max_restarts = int(bot["max_restarts"])

                if in_crash_loop:
                    new_status = "crash_loop"
                    self._next_restart_at.pop(bot_id, None)
                    msg = f"Crash loop detected ({len(bucket)} failures in 10m). Auto-restart paused."
                    self._emit_log(bot_id, msg, "ERROR", secrets)
                elif auto_restart and restart_count < max_restarts:
                    delay = min(300, 2 ** min(len(bucket), 8))
                    new_status = "crashed"
                    restart_count += 1
                    self._next_restart_at[bot_id] = now + delay
                    self._emit_log(
                        bot_id,
                        f"Crashed (exit {exit_code}). Restarting in {delay}s ({restart_count}/{max_restarts}).",
                        "WARN",
                        secrets,
                    )
                else:
                    new_status = "crashed"
                    self._next_restart_at.pop(bot_id, None)
                    self._emit_log(
                        bot_id,
                        f"Exited unexpectedly (exit {exit_code}). Auto-restart halted.",
                        "ERROR",
                        secrets,
                    )

                await conn.execute(
                    """
                    UPDATE bots
                    SET pid = NULL, started_at = NULL, last_exit_code = $2,
                        crash_loop = $3, status = $4, restart_count = $5
                    WHERE id = $1;
                    """,
                    bot_id,
                    exit_code,
                    in_crash_loop,
                    new_status,
                    restart_count,
                )
        except Exception as exc:
            db.mark_degraded(exc)
            return

        if in_crash_loop:
            tail = [redact_secrets(line, secrets) for line in self.tail_logs(bot_id, limit=15)]
            await send_telegram_alert(
                bot_name=bot_name,
                reason=f"Crash loop ({len(bucket)} failures in 10m)",
                exit_code=exit_code,
                tail_lines=tail,
            )

    async def _check_restarts(self) -> None:
        if not db.is_ready:
            return
        now = time.time()
        for bot_id, target_ts in list(self._next_restart_at.items()):
            if now >= target_ts:
                self._next_restart_at.pop(bot_id, None)
                try:
                    await self.start_bot(bot_id, reset_crashes=False)
                except Exception as exc:
                    self._emit_log(bot_id, f"Auto-restart failed: {exc}", "ERROR")

    async def _check_schedules(self) -> None:
        if not db.is_ready or not db.pool:
            return
        now_dt = datetime.now(timezone.utc)
        minute_key = now_dt.strftime("%Y-%m-%d %H:%M")
        try:
            async with db.pool.acquire() as conn:
                scheds = await conn.fetch("SELECT id, bot_id, action, cron FROM schedules WHERE enabled = TRUE;")
        except Exception as exc:
            db.mark_degraded(exc)
            return

        for row in scheds:
            sched_id = row["id"]
            bot_id = str(row["bot_id"])
            action = str(row["action"])
            expr = str(row["cron"])
            if not croniter.is_valid(expr):
                continue
            key = f"{sched_id}:{minute_key}"
            if self._last_cron_minute.get(str(sched_id)) == key:
                continue
            if not croniter.match(expr, now_dt):
                continue
            self._last_cron_minute[str(sched_id)] = key
            try:
                if action == "start" and not self.is_running(bot_id):
                    await self.start_bot(bot_id, reset_crashes=True)
                elif action == "stop" and self.is_running(bot_id):
                    await self.stop_bot(bot_id, force=False)
                elif action == "restart":
                    await self.restart_bot(bot_id)
                self._emit_log(bot_id, f"Schedule executed: {action} ({expr}).", "SYSTEM")
            except Exception as exc:
                self._emit_log(bot_id, f"Schedule '{action}' failed: {exc}", "ERROR")


manager = ProcessManager()
