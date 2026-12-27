"""Lightweight domain dataclasses and asyncpg row mappers for SpyHosting."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_bot_id() -> str:
    return str(uuid4())


@dataclass
class User:
    id: int
    email: str
    password_hash: str
    created_at: datetime
    role: str = "admin"  # admin | vuser
    vcode_id: int | None = None
    display_name: str = ""
    session_id: str = ""
    max_bots: int | None = None
    max_ram_mb: int | None = None
    max_cpu_percent: float | None = None
    max_disk_mb: int | None = None
    expires_at: datetime | None = None

    @classmethod
    def from_record(cls, row: Any) -> "User":
        email = str(row["email"])
        return cls(
            id=int(row["id"]),
            email=email,
            password_hash=str(row["password_hash"]),
            created_at=row["created_at"],
            role="admin",
            display_name=email,
        )


@dataclass
class Bot:
    id: str
    user_id: int
    name: str
    status: str = "stopped"
    entrypoint: str = "main.py"
    created_at: datetime | None = None
    started_at: datetime | None = None
    auto_restart: bool = True
    max_restarts: int = 10
    cpu_limit: float = 80.0
    ram_limit: int = 256
    restart_count: int = 0
    last_exit_code: int | None = None
    crash_loop: bool = False
    pid: int | None = None
    vcode_id: int | None = None
    owner_name: str = "Admin"

    @classmethod
    def from_record(cls, row: Any) -> "Bot":
        vcode_id = row["vcode_id"] if "vcode_id" in row and row["vcode_id"] is not None else None
        owner_name = str(row["owner_name"]) if "owner_name" in row and row["owner_name"] else ("Admin" if vcode_id is None else f"V-User #{vcode_id}")
        return cls(
            id=str(row["id"]),
            user_id=int(row["user_id"]),
            name=str(row["name"]),
            status=str(row["status"]),
            entrypoint=str(row["entrypoint"]),
            created_at=row["created_at"],
            started_at=row["started_at"],
            auto_restart=bool(row["auto_restart"]),
            max_restarts=int(row["max_restarts"]),
            cpu_limit=float(row["cpu_limit"]),
            ram_limit=int(row["ram_limit"]),
            restart_count=int(row["restart_count"]),
            last_exit_code=row["last_exit_code"],
            crash_loop=bool(row["crash_loop"]),
            pid=row["pid"],
            vcode_id=int(vcode_id) if vcode_id is not None else None,
            owner_name=owner_name,
        )


@dataclass
class BotEnv:
    id: int
    bot_id: str
    key: str
    value: str

    @classmethod
    def from_record(cls, row: Any) -> "BotEnv":
        return cls(
            id=int(row["id"]),
            bot_id=str(row["bot_id"]),
            key=str(row["key"]),
            value=str(row["value"]),
        )


@dataclass
class BotFile:
    id: int
    bot_id: str
    path: str
    size: int
    content: str
    updated_at: datetime

    @classmethod
    def from_record(cls, row: Any) -> "BotFile":
        return cls(
            id=int(row["id"]),
            bot_id=str(row["bot_id"]),
            path=str(row["path"]),
            size=int(row["size"]),
            content=str(row["content"] or ""),
            updated_at=row["updated_at"],
        )


@dataclass
class LogEntry:
    id: int
    bot_id: str
    level: str
    message: str
    created_at: datetime

    @classmethod
    def from_record(cls, row: Any) -> "LogEntry":
        return cls(
            id=int(row["id"]),
            bot_id=str(row["bot_id"]),
            level=str(row["level"]),
            message=str(row["message"]),
            created_at=row["created_at"],
        )


@dataclass
class Schedule:
    id: int
    bot_id: str
    action: str
    cron: str
    enabled: bool

    @classmethod
    def from_record(cls, row: Any) -> "Schedule":
        return cls(
            id=int(row["id"]),
            bot_id=str(row["bot_id"]),
            action=str(row["action"]),
            cron=str(row["cron"]),
            enabled=bool(row["enabled"]),
        )
