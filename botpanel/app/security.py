"""Authentication helpers, pre-login protections, rate limiting, path confinement, zip validation, and secret redaction."""

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import struct
import time
import zipfile
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

import bcrypt
import httpx
import jwt
from fastapi import HTTPException, status

from app.config import get_settings

ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
BOT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
ENTRYPOINT_RE = re.compile(r"^[a-zA-Z0-9._/-]{1,120}\.py$")
SHELL_META_RE = re.compile(r"[;&|`$<>\\!\n\r\x00'\"(){}\[\]*?~]")

# Pre-computed valid bcrypt hash for anti-enumeration dummy timing
DUMMY_BCRYPT_HASH = bcrypt.hashpw(b"spyhosting-dummy-timing-guard", bcrypt.gensalt(rounds=12)).decode("utf-8")

# Single-use math challenge replay registry (challenge_id -> expires_at_monotonic)
_used_challenges: dict[str, float] = {}

# In-memory fallback IP ban cache (ip -> (expires_at_epoch, reason))
_mem_ip_bans: dict[str, tuple[float, str]] = {}


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def constant_time_equals(a: str, b: str) -> bool:
    ha = hashlib.sha256(a.encode("utf-8")).digest()
    hb = hashlib.sha256(b.encode("utf-8")).digest()
    return hmac.compare_digest(ha, hb)


def create_access_token(user_id: int, email: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "email": email,
        "jti": secrets.token_urlsafe(16),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.effective_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.effective_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token",
        ) from exc


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    """Validate RFC 6238 6-digit TOTP against Base32 secret using constant-time digest comparison."""
    cleaned_secret = secret.strip().replace(" ", "").upper()
    cleaned_code = re.sub(r"\s+", "", code or "")
    if not cleaned_secret or not re.fullmatch(r"\d{6}", cleaned_code):
        return False
    pad_len = (-len(cleaned_secret)) % 8
    try:
        key = base64.b32decode(cleaned_secret + ("=" * pad_len), casefold=True)
    except Exception:
        return False

    step = int(time.time() // 30)
    for offset in range(-window, window + 1):
        counter = step + offset
        if counter < 0:
            continue
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        pos = digest[-1] & 0x0F
        binary = struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF
        otp = f"{binary % 1_000_000:06d}"
        if constant_time_equals(otp, cleaned_code):
            return True
    return False


def create_math_challenge() -> dict[str, str]:
    """Generate a single-use HMAC-signed math challenge for pre-login human verification."""
    settings = get_settings()
    a = secrets.randbelow(19) + 2
    b = secrets.randbelow(15) + 1
    op_add = secrets.randbelow(2) == 0
    if op_add:
        prompt = f"What is {a} + {b}?"
        ans = str(a + b)
    else:
        hi, lo = max(a, b) + 3, min(a, b)
        prompt = f"What is {hi} - {lo}?"
        ans = str(hi - lo)

    payload = {
        "id": secrets.token_urlsafe(12),
        "ans": ans,
        "exp": int(time.time()) + 300,
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(settings.effective_secret_key.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"token": f"{raw}.{sig}", "prompt": prompt}


def verify_and_consume_math_challenge(token: str, answer: str) -> bool:
    """Verify and immediately invalidate a single-use signed math challenge."""
    settings = get_settings()
    if not token or "." not in token:
        return False
    raw, sig = token.split(".", 1)
    expected_sig = hmac.new(
        settings.effective_secret_key.encode("utf-8"),
        raw.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False

    try:
        padded = raw + ("=" * ((-len(raw)) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        cid = str(payload["id"])
        expected_ans = str(payload["ans"])
        exp = int(payload["exp"])
    except Exception:
        return False

    now_epoch = time.time()
    if exp < now_epoch:
        return False

    now_mono = time.monotonic()
    for stale_id, stale_exp in list(_used_challenges.items()):
        if stale_exp <= now_mono or len(_used_challenges) > 5000:
            _used_challenges.pop(stale_id, None)

    if cid in _used_challenges:
        return False
    _used_challenges[cid] = now_mono + 360.0

    cleaned_ans = (answer or "").strip()
    return constant_time_equals(cleaned_ans, expected_ans)


async def verify_turnstile(token: str, remote_ip: str) -> bool:
    settings = get_settings()
    if not settings.turnstile_enabled:
        return True
    if not token or not token.strip():
        return False
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={
                    "secret": settings.turnstile_secret_key.strip(),
                    "response": token.strip(),
                    "remoteip": remote_ip,
                },
            )
        if resp.status_code != 200:
            return False
        data = resp.json()
        return bool(data.get("success"))
    except Exception:
        return False


def record_mem_ip_ban(ip: str, reason: str, duration_seconds: int = 1800) -> None:
    _mem_ip_bans[ip] = (time.time() + duration_seconds, reason)


def check_mem_ip_ban(ip: str) -> str | None:
    entry = _mem_ip_bans.get(ip)
    if not entry:
        return None
    expires_at, reason = entry
    if time.time() >= expires_at:
        _mem_ip_bans.pop(ip, None)
        return None
    return reason


class LoginRateLimiter:
    """In-memory sliding window rate limiter with progressive cooldown and 15m lockout."""

    PROGRESSIVE_DELAYS = {2: 2, 3: 5, 4: 15}

    def __init__(self, max_attempts: int = 5, window_seconds: int = 900) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._cooldown_until: dict[str, float] = {}
        self._locked_until: dict[str, float] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._attempts[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def check_allowed(self, key: str) -> None:
        now = time.monotonic()
        lock_until = self._locked_until.get(key, 0.0)
        if lock_until > now:
            retry_after = max(1, int(math.ceil(lock_until - now)))
            mins = max(1, int(math.ceil(retry_after / 60)))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many attempts. Try again in {mins} minute{'s' if mins != 1 else ''}.",
                headers={"Retry-After": str(retry_after)},
            )

        cooldown_until = self._cooldown_until.get(key, 0.0)
        if cooldown_until > now:
            retry_after = max(1, int(math.ceil(cooldown_until - now)))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many attempts. Please wait {retry_after}s before trying again.",
                headers={"Retry-After": str(retry_after)},
            )

        bucket = self._prune(key, now)
        if len(bucket) >= self.max_attempts:
            retry_after = max(1, int(math.ceil(self.window_seconds - (now - bucket[0]))))
            mins = max(1, int(math.ceil(retry_after / 60)))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many attempts. Try again in {mins} minute{'s' if mins != 1 else ''}.",
                headers={"Retry-After": str(retry_after)},
            )

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        bucket = self._prune(key, now)
        bucket.append(now)
        count = len(bucket)
        if count >= self.max_attempts:
            self._locked_until[key] = now + self.window_seconds
        elif count in self.PROGRESSIVE_DELAYS:
            self._cooldown_until[key] = now + self.PROGRESSIVE_DELAYS[count]

    def reset(self, key: str) -> None:
        self._attempts.pop(key, None)
        self._cooldown_until.pop(key, None)
        self._locked_until.pop(key, None)


def validate_bot_name(name: str) -> str:
    cleaned = name.strip()
    if not BOT_NAME_RE.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bot name must be 2-64 chars: letters, digits, dot, underscore, or hyphen.",
        )
    return cleaned


def validate_entrypoint(entrypoint: str) -> str:
    cleaned = (entrypoint or "").strip().replace("\\", "/").lstrip("/")
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned.split("/")
        or SHELL_META_RE.search(cleaned)
        or not ENTRYPOINT_RE.match(cleaned)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Entrypoint must be a valid relative .py file path inside the bot workspace.",
        )
    return cleaned


def validate_env_key(key: str) -> str:
    cleaned = key.strip()
    if not ENV_KEY_RE.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Env key must match ^[A-Z_][A-Z0-9_]{0,127}$.",
        )
    return cleaned


def get_bot_dir(bot_id: str) -> Path:
    settings = get_settings()
    settings.bots_dir.mkdir(parents=True, exist_ok=True)
    base = Path(os.path.realpath(settings.bots_dir))
    target = Path(os.path.realpath(base / bot_id))
    if base not in target.parents:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid bot ID.")
    return target


def resolve_safe_path(bot_dir: Path, rel_path: str) -> Path:
    """Resolve rel_path strictly inside bot_dir, preventing path traversal and symlink escapes."""
    if not rel_path or "\x00" in rel_path:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid file path.")
    raw = rel_path.replace("\\", "/").lstrip("/")
    if not raw or raw in {".", ".."}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid file path.")
    parts = [p for p in raw.split("/") if p not in {"", "."}]
    if not parts or any(p == ".." for p in parts) or parts[0] in {".venv", ".py_packages", ".git"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Path traversal or protected runtime directory access is not permitted.",
        )

    base_real = Path(os.path.realpath(bot_dir))
    cur = base_real
    for segment in parts:
        cur = cur / segment
        if os.path.lexists(cur) and os.path.islink(cur):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Symbolic links are not permitted in bot workspaces.",
            )

    candidate = Path(os.path.realpath(base_real / Path(*parts)))
    if candidate != base_real and base_real not in candidate.parents:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Path escapes bot directory.")
    if candidate == base_real:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target must be a file path.")
    return candidate


def calculate_dir_size(directory: Path) -> int:
    total = 0
    if not directory.exists():
        return 0
    for root, _dirs, files in os.walk(directory, followlinks=False):
        for fname in files:
            fpath = Path(root) / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.stat().st_size
            except OSError:
                continue
    return total


def enforce_disk_quota(bot_dir: Path, additional_bytes: int) -> None:
    settings = get_settings()
    current = calculate_dir_size(bot_dir)
    if current + additional_bytes > settings.max_bot_disk_bytes:
        limit_mb = settings.max_bot_disk_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Disk quota exceeded ({limit_mb} MB limit per bot).",
        )


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[str]:
    """Extract zip entries safely, blocking zip-slip, symlinks, and zip bombs."""
    settings = get_settings()
    extracted: list[str] = []
    total_size = 0
    base = Path(os.path.realpath(dest_dir))

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > settings.max_extract_files:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Archive exceeds maximum file count ({settings.max_extract_files}).",
            )
        for info in infos:
            if info.is_dir():
                continue
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Archive contains disallowed symbolic links.",
                )
            total_size += info.file_size
            if total_size > settings.max_extract_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Extracted archive exceeds safety size limit.",
                )
            target = resolve_safe_path(base, info.filename)
            enforce_disk_quota(base, info.file_size)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            extracted.append(str(target.relative_to(base)))

    return extracted


def redact_secrets(message: str, secrets_values: Iterable[str]) -> str:
    """Replace any non-trivial env secret values found in log lines."""
    redacted = message
    for value in secrets_values:
        if value and len(value) >= 4:
            redacted = redacted.replace(value, "[REDACTED]")
    return redacted


def mask_value(value: str) -> str:
    if not value:
        return ""
    return "••••••••"


def sanitize_error(exc: Exception | str, fallback: str = "Operation failed.") -> str:
    raw = str(exc) if not isinstance(exc, str) else exc
    if not raw or "Traceback" in raw or "postgresql://" in raw or "postgres://" in raw:
        return fallback
    cleaned = re.sub(r"/(?:tmp|var|app|home|root|etc|usr)/[^\s:'\"]+", "[path]", raw)
    cleaned = re.sub(r"Bearer\s+[A-Za-z0-9._-]+", "Bearer [redacted]", cleaned, flags=re.IGNORECASE)
    return cleaned[:240]
