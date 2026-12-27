"""Neon Postgres asyncpg pool, retry/read-only state, schema setup, and admin seeding."""

import asyncio
import logging
import ssl
from urllib.parse import urlparse

import asyncpg

from app.config import get_settings

log = logging.getLogger("botpanel.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bots (
    id VARCHAR(36) PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(80) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'stopped',
    entrypoint VARCHAR(120) NOT NULL DEFAULT 'main.py',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ NULL,
    auto_restart BOOLEAN NOT NULL DEFAULT TRUE,
    max_restarts INTEGER NOT NULL DEFAULT 10,
    cpu_limit DOUBLE PRECISION NOT NULL DEFAULT 80.0,
    ram_limit INTEGER NOT NULL DEFAULT 256,
    restart_count INTEGER NOT NULL DEFAULT 0,
    last_exit_code INTEGER NULL,
    crash_loop BOOLEAN NOT NULL DEFAULT FALSE,
    pid INTEGER NULL,
    vcode_id BIGINT NULL
);
ALTER TABLE bots ADD COLUMN IF NOT EXISTS vcode_id BIGINT NULL;
CREATE INDEX IF NOT EXISTS ix_bots_user_id ON bots(user_id);
CREATE INDEX IF NOT EXISTS ix_bots_vcode_id ON bots(vcode_id);

CREATE TABLE IF NOT EXISTS bot_env (
    id BIGSERIAL PRIMARY KEY,
    bot_id VARCHAR(36) NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    key VARCHAR(128) NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    CONSTRAINT uq_bot_env_key UNIQUE (bot_id, key)
);
CREATE INDEX IF NOT EXISTS ix_bot_env_bot_id ON bot_env(bot_id);

CREATE TABLE IF NOT EXISTS bot_files (
    id BIGSERIAL PRIMARY KEY,
    bot_id VARCHAR(36) NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    path VARCHAR(512) NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    content TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_bot_file_path UNIQUE (bot_id, path)
);
ALTER TABLE bot_files ADD COLUMN IF NOT EXISTS content TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS ix_bot_files_bot_id ON bot_files(bot_id);

CREATE TABLE IF NOT EXISTS logs (
    id BIGSERIAL PRIMARY KEY,
    bot_id VARCHAR(36) NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    level VARCHAR(16) NOT NULL DEFAULT 'INFO',
    message TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_logs_bot_id_created ON logs(bot_id, created_at DESC);

CREATE TABLE IF NOT EXISTS schedules (
    id BIGSERIAL PRIMARY KEY,
    bot_id VARCHAR(36) NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    action VARCHAR(16) NOT NULL,
    cron VARCHAR(64) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS ix_schedules_bot_id ON schedules(bot_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    actor VARCHAR(255) NOT NULL DEFAULT '',
    ip VARCHAR(64) NOT NULL DEFAULT '',
    device TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS ip_bans (
    id BIGSERIAL PRIMARY KEY,
    ip VARCHAR(64) NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_ip_bans_ip ON ip_bans(ip);

CREATE TABLE IF NOT EXISTS v_codes (
    id BIGSERIAL PRIMARY KEY,
    vname VARCHAR(64) NOT NULL UNIQUE,
    code_hash VARCHAR(255) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NULL,
    max_bots INTEGER NOT NULL DEFAULT 1,
    max_ram_mb INTEGER NOT NULL DEFAULT 256,
    max_cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 80.0,
    max_disk_mb INTEGER NOT NULL DEFAULT 128,
    note TEXT NOT NULL DEFAULT '',
    banned BOOLEAN NOT NULL DEFAULT FALSE,
    ban_reason TEXT NOT NULL DEFAULT '',
    ban_expires_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_v_codes_vname ON v_codes(vname);

CREATE TABLE IF NOT EXISTS user_sessions (
    sid VARCHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL DEFAULT 0,
    vcode_id BIGINT NULL REFERENCES v_codes(id) ON DELETE CASCADE,
    role VARCHAR(16) NOT NULL DEFAULT 'admin',
    display_name VARCHAR(255) NOT NULL,
    ip VARCHAR(64) NOT NULL DEFAULT '',
    device TEXT NOT NULL DEFAULT '',
    login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_user_sessions_vcode_id ON user_sessions(vcode_id);

CREATE TABLE IF NOT EXISTS panel_settings (
    key VARCHAR(64) PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
"""


def _build_ssl_arg(dsn: str) -> ssl.SSLContext | bool:
    parsed = urlparse(dsn)
    query = parsed.query.lower()
    host = (parsed.hostname or "").lower()
    if "sslmode=disable" in query:
        return False
    if "sslmode=require" in query or "neon.tech" in host or "-pooler" in host:
        ctx = ssl.create_default_context()
        return ctx
    return False


class NeonDatabase:
    def __init__(self) -> None:
        self.pool: asyncpg.Pool | None = None
        self.read_only: bool = True
        self.last_error: str | None = "Connecting to Postgres..."
        self._connect_lock = asyncio.Lock()

    @property
    def is_ready(self) -> bool:
        return self.pool is not None and not self.read_only

    async def connect_with_retries(self, attempts: int = 5, backoff_seconds: float = 2.0) -> bool:
        settings = get_settings()
        dsn = settings.database_url.strip()
        if not dsn:
            self.read_only = True
            self.last_error = "DATABASE_URL is not configured."
            log.error("DATABASE_URL is missing; panel marked read-only.")
            return False

        parsed = urlparse(dsn)
        if parsed.hostname and "-pooler" not in parsed.hostname:
            log.warning(
                "DATABASE_URL host '%s' does not contain '-pooler'. Use Neon's pooled connection string for Render.",
                parsed.hostname,
            )

        ssl_opt = _build_ssl_arg(dsn)
        async with self._connect_lock:
            for attempt in range(1, attempts + 1):
                try:
                    pool = await asyncpg.create_pool(
                        dsn=dsn,
                        min_size=1,
                        max_size=3,
                        command_timeout=10,
                        ssl=ssl_opt,
                    )
                    async with pool.acquire() as conn:
                        await conn.execute("SELECT 1;")
                    self.pool = pool
                    await self.ensure_schema()
                    self.read_only = False
                    self.last_error = None
                    log.info("Connected to Neon Postgres pool (min=1, max=3, timeout=10s).")
                    return True
                except Exception as exc:
                    self.last_error = str(exc)
                    log.warning(
                        "Postgres connect attempt %d/%d failed: %s",
                        attempt,
                        attempts,
                        exc,
                    )
                    if attempt < attempts:
                        await asyncio.sleep(backoff_seconds)

            self.read_only = True
            log.error("Postgres unavailable after %d attempts; serving /healthz in read-only mode.", attempts)
            return False

    async def try_reconnect(self) -> bool:
        if self.is_ready:
            return True
        if self.pool is not None:
            try:
                async with self.pool.acquire() as conn:
                    await conn.execute("SELECT 1;")
                await self.ensure_schema()
                self.read_only = False
                self.last_error = None
                log.info("Postgres connection recovered; exiting read-only mode.")
                return True
            except Exception as exc:
                self.last_error = str(exc)
                return False
        return await self.connect_with_retries(attempts=1, backoff_seconds=0)

    def mark_degraded(self, exc: Exception) -> None:
        self.last_error = str(exc)
        if not self.read_only:
            log.error("Postgres operation failed; entering read-only mode: %s", exc)
        self.read_only = True

    async def ensure_schema(self) -> None:
        if not self.pool:
            raise RuntimeError("Postgres pool is not initialized.")
        async with self.pool.acquire() as conn:
            await conn.execute(SCHEMA_SQL)

    async def seed_admin_if_empty(self, email: str, password: str) -> bool:
        if not self.is_ready or not email or not password:
            return False
        from app.security import hash_password

        assert self.pool is not None
        normalized = email.strip().lower()
        async with self.pool.acquire() as conn:
            total = await conn.fetchval("SELECT COUNT(*) FROM users;")
            if total and int(total) > 0:
                return False
            await conn.execute(
                """
                INSERT INTO users (email, password_hash)
                VALUES ($1, $2)
                ON CONFLICT (email) DO NOTHING;
                """,
                normalized,
                hash_password(password),
            )
            log.info("Seeded initial admin user '%s'.", normalized)
            return True

    async def log_audit(
        self,
        event_type: str,
        actor: str = "",
        ip: str = "",
        device: str = "",
        detail: str = "",
    ) -> None:
        log.info("SECURITY_AUDIT event=%s actor=%s ip=%s detail=%s", event_type, actor, ip, detail[:200])
        if not self.is_ready or not self.pool:
            return
        try:
            async with self.pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO audit_logs (event_type, actor, ip, device, detail)
                    VALUES ($1, $2, $3, $4, $5);
                    """,
                    event_type[:64],
                    actor[:255],
                    ip[:64],
                    device[:300],
                    detail[:500],
                )
        except Exception as exc:
            log.debug("Skipping security audit DB write: %s", exc)

    async def is_ip_banned(self, ip: str) -> str | None:
        if not self.is_ready or not self.pool:
            return None
        try:
            async with self.pool.acquire() as conn:
                active = await conn.fetchrow(
                    "SELECT reason FROM ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > NOW());",
                    ip[:64],
                )
                if not active:
                    await conn.execute("DELETE FROM ip_bans WHERE ip = $1 AND expires_at IS NOT NULL AND expires_at <= NOW();", ip[:64])
                    return None
                return str(active["reason"] or "Access restricted.")
        except Exception:
            return None

    async def ban_ip(self, ip: str, reason: str, duration_seconds: int = 1800) -> None:
        if not self.is_ready or not self.pool:
            return
        try:
            async with self.pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO ip_bans (ip, reason, expires_at)
                    VALUES ($1, $2, NOW() + ($3 || ' seconds')::INTERVAL)
                    ON CONFLICT (ip) DO UPDATE
                    SET reason = EXCLUDED.reason,
                        expires_at = EXCLUDED.expires_at;
                    """,
                    ip[:64],
                    reason[:400],
                    str(int(duration_seconds)),
                )
        except Exception as exc:
            log.warning("Failed storing IP ban in DB: %s", exc)

    async def close(self) -> None:
        if self.pool is not None:
            try:
                await asyncio.wait_for(self.pool.close(), timeout=3.0)
            except Exception as exc:
                log.warning("Error closing Postgres pool: %s", exc)
            finally:
                self.pool = None
                self.read_only = True


db = NeonDatabase()
