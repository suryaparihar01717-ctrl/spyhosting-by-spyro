"""Authentication routes, pre-login security checks, and asyncpg cookie-only dependencies."""

import asyncio
import time
from urllib.parse import quote_plus

from fastapi import APIRouter, Cookie, Form, HTTPException, Request, Response, status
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


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]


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


async def _run_pre_login_checks(
    request: Request,
    actor: str,
    honeypot: str,
    challenge_token: str,
    challenge_answer: str,
    turnstile_token: str,
) -> tuple[str, str]:
    """
    Execute all pre-login protections STRICTLY BEFORE database user lookup or password check:
      1. IP Ban check
      2. Honeypot trap -> immediate auto-ban + audit log
      3. Progressive rate limiter / 15-minute lockout check
      4. Cloudflare Turnstile or single-use signed math challenge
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
    pin_ok = bool(settings.admin_pin.strip()) and constant_time_equals(cleaned, settings.admin_pin.strip())
    totp_ok = bool(settings.admin_totp_secret.strip()) and verify_totp(settings.admin_totp_secret, cleaned)
    return pin_ok or totp_ok


async def _authenticate(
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
    await db.log_audit("auth.login_success", user.email, ip, device, "Authenticated via HttpOnly Strict cookie.")
    await _enforce_min_floor(start_mono)
    token = create_access_token(user.id, user.email)
    return user, token


@router.get("/challenge")
async def get_auth_challenge():
    if settings.turnstile_enabled:
        return {"turnstile": True, "site_key": settings.turnstile_site_key}
    return {"turnstile": False, **create_math_challenge()}


@router.post("/login")
async def login_json(
    payload: LoginRequest,
    request: Request,
    response: Response,
):
    user, token = await _authenticate(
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
    return {"ok": True, "user": {"id": user.id, "email": user.email}}


@router.post("/login-form")
async def login_form(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    website: str = Form(default=""),
    challenge_token: str = Form(default=""),
    challenge_answer: str = Form(default=""),
    cf_turnstile_response: str = Form(default="", alias="cf-turnstile-response"),
    otp_code: str = Form(default=""),
):
    try:
        _user, token = await _authenticate(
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
            url=f"/login?error={quote_plus(safe_msg)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    resp = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_auth_cookie(request, resp, token)
    return resp


@router.post("/logout")
async def logout(request: Request, response: Response):
    response.delete_cookie(key=settings.cookie_name, path="/", samesite="strict")
    await db.log_audit("auth.logout", "", client_ip(request), client_device(request), "Session cookie cleared.")
    return {"ok": True}


async def get_current_user(
    botpanel_session: str | None = Cookie(default=None),
) -> User:
    if not botpanel_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    payload = decode_access_token(botpanel_session)
    user_id = int(payload.get("sub", 0))
    if not db.is_ready or not db.pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        )
    try:
        async with db.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT id, email, password_hash, created_at FROM users WHERE id = $1;",
                user_id,
            )
    except Exception as exc:
        db.mark_degraded(exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable (read-only mode).",
        ) from exc

    if not row:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return User.from_record(row)


async def get_optional_user(
    botpanel_session: str | None = Cookie(default=None),
) -> User | None:
    if not botpanel_session:
        return None
    try:
        payload = decode_access_token(botpanel_session)
    except HTTPException:
        return None

    user_id = int(payload.get("sub", 0))
    if not db.is_ready or not db.pool:
        email = str(payload.get("email") or "admin")
        from datetime import datetime, timezone

        return User(id=user_id, email=email, password_hash="", created_at=datetime.now(timezone.utc))

    try:
        async with db.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT id, email, password_hash, created_at FROM users WHERE id = $1;",
                user_id,
            )
        return User.from_record(row) if row else None
    except Exception as exc:
        db.mark_degraded(exc)
        email = str(payload.get("email") or "admin")
        from datetime import datetime, timezone

        return User(id=user_id, email=email, password_hash="", created_at=datetime.now(timezone.utc))
