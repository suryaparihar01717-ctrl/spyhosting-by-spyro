"""Dual authentication (Admin + V-Code), pre-login security checks, session tracking, and asyncpg dependencies."""

import asyncio
import time
from datetime import datetime, timezone
from urllib.parse import quote_plus

from fastapi import APIRouter, Cookie, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, EmailStr

from app.config import get_settings
from app.db import db
from app.models import User
from app.security import (
    DUMMY_BCRYPT_HASH,
    LoginRateLimiter,
    check_mem_ip_ban,
    constant_time_equals,
    create_access_token,
    create_math_challenge,
    decode_access_token,
    record_mem_ip_ban,
    verify_and_consume_math_challenge,
    verify_password,
    verify_totp,
    verify_turnstile,
)

settings = get_settings()
rate_limiter = LoginRateLimiter(
    max_attempts=settings.login_max_attempts,
    window_seconds=settings.login_window_seconds,
)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    website: str = ""
    challenge_token: str = ""
    challenge_answer: str = ""
    turnstile_token: str = ""
    otp_code: str = ""


class VCodeLoginRequest(BaseModel):
    vname: str
    vcode: str
    website: str = ""
    challenge_token: str = ""
    challenge_answer: str = ""
    turnstile_token: str = ""


def client_ip(request: Request) -> str:
    # uvicorn runs with --proxy-headers so request.client.host reflects the trusted proxy hop;
    # never trust the spoofable leftmost X-Forwarded-For entry.
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def client_device(request: Request) -> str:
    return (request.headers.get("user-agent") or "unknown")[:280]


def _is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def _set_auth_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        secure=_is_https_request(request),
        samesite="strict",
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )


async def _enforce_min_floor(start_mono: float, floor_seconds: float = 0.18) -> None:
    elapsed = time.monotonic() - start_mono
    if elapsed < floor_seconds:
        await asyncio.sleep(floor_seconds - elapsed)


async def get_maintenance_state() -> tuple[bool, str]:
    default_msg = "SpyHosting is undergoing scheduled maintenance. Please check back shortly."
    if not db.is_ready or not db.pool:
        return False, default_msg
    try:
        async with db.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT key, value FROM panel_settings WHERE key IN ('maintenance_mode', 'maintenance_message');"
            )
        kv = {str(r["key"]): str(r["value"]) for r in rows}
        return kv.get("maintenance_mode", "false").lower() == "true", kv.get("maintenance_message") or default_msg
    except Exception:
        return False, default_msg


async def _run_pre_login_checks(
    request: Request,
    actor: str,
    honeypot: str,
    challenge_token: str,
    challenge_answer: str,
    turnstile_token: str,
    *,
    is_vcode: bool = False,
) -> tuple[str, str]:
    """
    Execute all pre-login protections STRICTLY BEFORE database user lookup or credential check:
      1. IP Ban check
      2. Maintenance mode check for V-Code logins
      3. Honeypot trap -> immediate auto-ban + audit log
      4. Progressive rate limiter / 15-minute lockout check
      5. Cloudflare Turnstile or single-use signed math challenge
    """
    ip = client_ip(request)
    device = client_device(request)

    ban_reason = check_mem_ip_ban(ip) or await db.is_ip_banned(ip)
    if ban_reason:
        await db.log_audit("security.ip_blocked", actor, ip, device, "Blocked banned IP at login.")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied from this IP address.",
        )

    if is_vcode:
        maint, maint_msg = await get_maintenance_state()
        if maint:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=maint_msg)

    if honeypot and honeypot.strip():
        record_mem_ip_ban(ip, "Honeypot trap triggered", duration_seconds=1800)
        await db.ban_ip(ip, "Honeypot trap triggered", duration_seconds=1800)
        await db.log_audit("security.honeypot_triggered", actor, ip, device, "Hidden trap field populated; IP banned 30m.")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied.",
        )

    try:
        rate_limiter.check_allowed(ip)
    except HTTPException as exc:
        await db.log_audit("security.rate_limited", actor, ip, device, str(exc.detail))
        raise

    if settings.turnstile_enabled:
        ok = await verify_turnstile(turnstile_token, ip)
        if not ok:
            rate_limiter.record_failure(ip)
            await db.log_audit("security.turnstile_failed", actor, ip, device, "Turnstile verification failed.")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Human verification check failed. Please try again.",
            )
    else:
        if not verify_and_consume_math_challenge(challenge_token, challenge_answer):
            rate_limiter.record_failure(ip)
            await db.log_audit("security.challenge_failed", actor, ip, device, "Math challenge verification failed.")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Verification check failed. Please try again.",
            )

    return ip, device


def _verify_second_factor(otp_code: str) -> bool:
    if not settings.two_factor_enabled:
        return True
    cleaned = (otp_code or "").strip()
    if not cleaned:
        return False
    pin_ok = bool(settings.admin_pin_clean) and constant_time_equals(cleaned, settings.admin_pin_clean)
    totp_ok = bool(settings.admin_totp_secret_clean) and verify_totp(settings.admin_totp_secret_clean, cleaned)
    return pin_ok or totp_ok


async def _record_session(
    user_id: int,
    vcode_id: int | None,
    role: str,
    display_name: str,
    ip: str,
    device: str,
    sid: str,
    expires_at: datetime,
) -> None:
    if not db.is_ready or not db.pool:
        return
    try:
        async with db.pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO user_sessions (sid, user_id, vcode_id, role, display_name, ip, device, expires_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8);
                """,
                sid,
                user_id,
                vcode_id,
                role,
                display_name[:255],
                ip[:64],
                device[:300],
                expires_at,
            )
    except Exception:
        pass


async def _authenticate_admin(
    request: Request,
    email: str,
    password: str,
    honeypot: str = "",
    challenge_token: str = "",
    challenge_answer: str = "",
    turnstile_token: str = "",
    otp_code: str = "",
) -> tuple[User, str]:
    normalized_email = (email or "").strip().lower()
    ip, device = await _run_pre_login_checks(
        request=request,
        actor=normalized_email or "unknown",
        honeypot=honeypot,
        challenge_token=challenge_token,
        challenge_answer=challenge_answer,
        turnstile_token=turnstile_token,
        is_vcode=False,
    )

    if not db.is_ready or not db.pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode). Please try again shortly.",
        )

    start_mono = time.monotonic()
    try:
        async with db.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT id, email, password_hash, created_at FROM users WHERE email = $1;",
                normalized_email,
            )
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    user = User.from_record(row) if row else None
    candidate_hash = user.password_hash if user else DUMMY_BCRYPT_HASH
    password_ok = verify_password(password or "", candidate_hash)

    if not user or not password_ok or not _verify_second_factor(otp_code):
        rate_limiter.record_failure(ip)
        reason = "Invalid credentials or 2FA code." if (user and password_ok) else "Invalid credentials."
        await db.log_audit("auth.login_failed", normalized_email, ip, device, reason)
        await _enforce_min_floor(start_mono)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    rate_limiter.reset(ip)
    token, sid, exp_dt = create_access_token(user.id, user.email, role="admin", display_name=user.email)
    user.session_id = sid
    await _record_session(user.id, None, "admin", user.email, ip, device, sid, exp_dt)
    await db.log_audit("auth.login_success", user.email, ip, device, "Admin authenticated via HttpOnly Strict cookie.")
    await _enforce_min_floor(start_mono)
    return user, token


async def _authenticate_vcode(
    request: Request,
    vname: str,
    vcode: str,
    honeypot: str = "",
    challenge_token: str = "",
    challenge_answer: str = "",
    turnstile_token: str = "",
) -> tuple[User, str]:
    cleaned_vname = (vname or "").strip()
    ip, device = await _run_pre_login_checks(
        request=request,
        actor=cleaned_vname or "vcode-user",
        honeypot=honeypot,
        challenge_token=challenge_token,
        challenge_answer=challenge_answer,
        turnstile_token=turnstile_token,
        is_vcode=True,
    )

    if not db.is_ready or not db.pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode). Please try again shortly.",
        )

    start_mono = time.monotonic()
    try:
        async with db.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM v_codes WHERE LOWER(vname) = LOWER($1);",
                cleaned_vname,
            )
            admin_row = await conn.fetchrow("SELECT id FROM users ORDER BY id ASC LIMIT 1;")
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    candidate_hash = str(row["code_hash"]) if row else DUMMY_BCRYPT_HASH
    code_ok = verify_password(vcode or "", candidate_hash)

    if not row or not code_ok:
        rate_limiter.record_failure(ip)
        await db.log_audit("auth.vcode_failed", cleaned_vname, ip, device, "Invalid V-Name or V-Code.")
        await _enforce_min_floor(start_mono)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid V-Name or V-Code.")

    now_utc = datetime.now(timezone.utc)
    if bool(row["banned"]):
        ban_exp = row["ban_expires_at"]
        if ban_exp is not None and ban_exp <= now_utc:
            async with db.pool.acquire() as conn:
                await conn.execute(
                    "UPDATE v_codes SET banned = FALSE, ban_reason = '', ban_expires_at = NULL WHERE id = $1;",
                    int(row["id"]),
                )
        else:
            reason = str(row["ban_reason"] or "").strip()
            msg = f"Your account has been banned.{f' Reason: {reason}' if reason else ''}"
            await db.log_audit("auth.vcode_banned", str(row["vname"]), ip, device, msg)
            await _enforce_min_floor(start_mono)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)

    if not bool(row["enabled"]):
        await _enforce_min_floor(start_mono)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This V-Code has been disabled.")

    if row["expires_at"] is not None and row["expires_at"] <= now_utc:
        await _enforce_min_floor(start_mono)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This V-Code has expired.")

    rate_limiter.reset(ip)
    vcode_id = int(row["id"])
    owner_user_id = int(admin_row["id"]) if admin_row else 1
    actual_vname = str(row["vname"])

    async with db.pool.acquire() as conn:
        await conn.execute("UPDATE v_codes SET last_used_at = NOW() WHERE id = $1;", vcode_id)

    token, sid, exp_dt = create_access_token(
        owner_user_id,
        actual_vname,
        role="vuser",
        vcode_id=vcode_id,
        display_name=actual_vname,
    )
    await _record_session(owner_user_id, vcode_id, "vuser", actual_vname, ip, device, sid, exp_dt)
    await db.log_audit("auth.vcode_success", actual_vname, ip, device, "V-Code user signed in.")
    await _enforce_min_floor(start_mono)

    user = User(
        id=owner_user_id,
        email=actual_vname,
        password_hash="",
        created_at=now_utc,
        role="vuser",
        vcode_id=vcode_id,
        display_name=actual_vname,
        session_id=sid,
        max_bots=int(row["max_bots"]),
        max_ram_mb=int(row["max_ram_mb"]),
        max_cpu_percent=float(row["max_cpu_percent"]),
        max_disk_mb=int(row["max_disk_mb"]),
        expires_at=row["expires_at"],
    )
    return user, token


@router.get("/challenge")
async def get_auth_challenge():
    if settings.turnstile_enabled:
        return {"turnstile": True, "site_key": settings.turnstile_site_key_clean}
    return {"turnstile": False, **create_math_challenge()}


@router.post("/login")
async def login_json(
    payload: LoginRequest,
    request: Request,
    response: Response,
):
    user, token = await _authenticate_admin(
        request=request,
        email=payload.email,
        password=payload.password,
        honeypot=payload.website,
        challenge_token=payload.challenge_token,
        challenge_answer=payload.challenge_answer,
        turnstile_token=payload.turnstile_token,
        otp_code=payload.otp_code,
    )
    _set_auth_cookie(request, response, token)
    return {"ok": True, "user": {"id": user.id, "email": user.email, "role": user.role, "display_name": user.display_name}}


@router.post("/vcode-login")
async def vcode_login_json(
    payload: VCodeLoginRequest,
    request: Request,
    response: Response,
):
    user, token = await _authenticate_vcode(
        request=request,
        vname=payload.vname,
        vcode=payload.vcode,
        honeypot=payload.website,
        challenge_token=payload.challenge_token,
        challenge_answer=payload.challenge_answer,
        turnstile_token=payload.turnstile_token,
    )
    _set_auth_cookie(request, response, token)
    return {"ok": True, "user": {"id": user.id, "role": user.role, "display_name": user.display_name, "vcode_id": user.vcode_id}}


@router.post("/login-form")
async def login_form(
    request: Request,
    mode: str = Form(default="admin"),
    email: str = Form(default=""),
    password: str = Form(default=""),
    vname: str = Form(default=""),
    vcode: str = Form(default=""),
    website: str = Form(default=""),
    challenge_token: str = Form(default=""),
    challenge_answer: str = Form(default=""),
    cf_turnstile_response: str = Form(default="", alias="cf-turnstile-response"),
    otp_code: str = Form(default=""),
):
    login_mode = "vcode" if mode == "vcode" else "admin"
    try:
        if login_mode == "vcode":
            _user, token = await _authenticate_vcode(
                request=request,
                vname=vname,
                vcode=vcode,
                honeypot=website,
                challenge_token=challenge_token,
                challenge_answer=challenge_answer,
                turnstile_token=cf_turnstile_response,
            )
        else:
            _user, token = await _authenticate_admin(
                request=request,
                email=email,
                password=password,
                honeypot=website,
                challenge_token=challenge_token,
                challenge_answer=challenge_answer,
                turnstile_token=cf_turnstile_response,
                otp_code=otp_code,
            )
    except HTTPException as exc:
        safe_msg = str(exc.detail or "Authentication failed.")[:140]
        return RedirectResponse(
            url=f"/login?mode={login_mode}&error={quote_plus(safe_msg)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    resp = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_auth_cookie(request, resp, token)
    return resp


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    botpanel_session: str | None = Cookie(default=None),
):
    if botpanel_session and db.is_ready and db.pool:
        try:
            payload = decode_access_token(botpanel_session)
            sid = str(payload.get("sid") or "")
            if sid:
                async with db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM user_sessions WHERE sid = $1;", sid)
        except Exception:
            pass
    response.delete_cookie(key=settings.cookie_name, path="/", samesite="strict")
    await db.log_audit("auth.logout", "", client_ip(request), client_device(request), "Session cookie cleared.")
    return {"ok": True}


async def _resolve_user_from_token(token: str) -> User:
    payload = decode_access_token(token)
    user_id = int(payload.get("sub", 0))
    role = str(payload.get("role") or "admin")
    sid = str(payload.get("sid") or "")
    vcode_id = payload.get("vcode_id")

    if not sid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token.",
        )

    if not db.is_ready or not db.pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        )
    try:
        async with db.pool.acquire() as conn:
            sess = await conn.fetchrow(
                "SELECT sid, role, vcode_id, expires_at FROM user_sessions WHERE sid = $1;",
                sid,
            )
            if not sess or sess["expires_at"] <= datetime.now(timezone.utc):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session terminated or expired.",
                )
            if str(sess["role"]) != role:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session role mismatch.")
            await conn.execute("UPDATE user_sessions SET last_active_at = NOW() WHERE sid = $1;", sid)

            if role == "vuser":
                effective_vcode_id = sess["vcode_id"] if sess["vcode_id"] is not None else vcode_id
                if effective_vcode_id is None:
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid V-Code session.")
                vrow = await conn.fetchrow("SELECT * FROM v_codes WHERE id = $1;", int(effective_vcode_id))
                now_utc = datetime.now(timezone.utc)
                ban_active = bool(vrow["banned"]) if vrow else False
                if vrow and ban_active and vrow["ban_expires_at"] is not None and vrow["ban_expires_at"] <= now_utc:
                    await conn.execute(
                        "UPDATE v_codes SET banned = FALSE, ban_reason = '', ban_expires_at = NULL WHERE id = $1;",
                        int(vrow["id"]),
                    )
                    ban_active = False
                if not vrow or not bool(vrow["enabled"]) or ban_active or (
                    vrow["expires_at"] is not None and vrow["expires_at"] <= now_utc
                ):
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="V-Code access revoked or expired.")
                return User(
                    id=user_id,
                    email=str(vrow["vname"]),
                    password_hash="",
                    created_at=now_utc,
                    role="vuser",
                    vcode_id=int(vrow["id"]),
                    display_name=str(vrow["vname"]),
                    session_id=sid,
                    max_bots=int(vrow["max_bots"]),
                    max_ram_mb=int(vrow["max_ram_mb"]),
                    max_cpu_percent=float(vrow["max_cpu_percent"]),
                    max_disk_mb=int(vrow["max_disk_mb"]),
                    expires_at=vrow["expires_at"],
                )

            if role != "admin":
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session role.")

            row = await conn.fetchrow(
                "SELECT id, email, password_hash, created_at FROM users WHERE id = $1;",
                user_id,
            )
    except HTTPException:
        raise
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    if not row:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    user = User.from_record(row)
    user.session_id = sid
    return user


async def get_current_user(
    botpanel_session: str | None = Cookie(default=None),
) -> User:
    if not botpanel_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return await _resolve_user_from_token(botpanel_session)


async def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return user


async def get_optional_user(
    botpanel_session: str | None = Cookie(default=None),
) -> User | None:
    if not botpanel_session or not db.is_ready or not db.pool:
        return None
    try:
        return await _resolve_user_from_token(botpanel_session)
    except HTTPException:
        return None
