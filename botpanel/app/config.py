"""Application settings loaded from environment variables for Render + Neon Postgres."""

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SpyHosting"
    env: str = "production"
    host: str = "0.0.0.0"
    port: int = Field(default=8000, alias="PORT")

    # Security / JWT (prefers SECRET_KEY, falls back to JWT_SECRET)
    secret_key: str = Field(default="", alias="SECRET_KEY")
    jwt_secret: str = Field(default="", alias="JWT_SECRET")
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 720
    cookie_name: str = "botpanel_session"
    login_max_attempts: int = 5
    login_window_seconds: int = 900

    # Neon Postgres pooled DSN (host should contain -pooler and sslmode=require)
    database_url: str = Field(default="", alias="DATABASE_URL")

    # Ephemeral-only writable paths (/tmp and /var/log/bots)
    bots_dir: Path = Path("/tmp/bots")
    logs_dir: Path = Path("/var/log/bots")
    wheels_dir: Path = Path("/app/wheels")

    # Render Free Tier resource & concurrency limits
    max_bots: int = Field(default=1, alias="MAX_BOTS")
    ram_soft_mb: int = Field(default=380, alias="RAM_SOFT_MB")
    ram_hard_mb: int = Field(default=450, alias="RAM_HARD_MB")

    max_bot_disk_bytes: int = 128 * 1024 * 1024   # 128 MB ephemeral /tmp cap per bot
    max_upload_bytes: int = 10 * 1024 * 1024      # 10 MB per upload
    max_extract_bytes: int = 64 * 1024 * 1024     # 64 MB zip bomb guard
    max_extract_files: int = 1000
    stop_timeout_seconds: int = 5
    log_max_bytes: int = 5 * 1024 * 1024          # 5 MB per rotated log
    log_backup_count: int = 2                     # 5 MB x 2 rotation
    log_tail_lines: int = 500
    crash_loop_threshold: int = 5
    crash_loop_window_seconds: int = 600          # 10 min

    # First-boot admin seed
    admin_email: str = Field(default="admin@example.com", alias="ADMIN_EMAIL")
    admin_password: str = Field(default="", alias="ADMIN_PASSWORD")

    # Pre-login hardening: Cloudflare Turnstile, strict origins, optional 2FA/PIN
    turnstile_site_key: str = Field(default="", alias="TURNSTILE_SITE_KEY")
    turnstile_secret_key: str = Field(default="", alias="TURNSTILE_SECRET_KEY")
    allowed_origins: str = Field(default="", alias="ALLOWED_ORIGINS")
    admin_pin: str = Field(default="", alias="ADMIN_PIN")
    admin_totp_secret: str = Field(default="", alias="ADMIN_TOTP_SECRET")

    # Bot source backup / restore repository (GitHub owner/repo or https URL)
    files_repo: str = Field(default="", alias="FILES_REPO")
    files_token: str = Field(default="", alias="FILES_TOKEN")

    # Telegram Bot API HTTPS crash notifications (SMTP blocked on Render free tier)
    telegram_bot_token: str = Field(default="", alias="TELEGRAM_BOT_TOKEN")
    telegram_chat_id: str = Field(default="", alias="TELEGRAM_CHAT_ID")

    @staticmethod
    def _clean_opt(val: str) -> str:
        v = (val or "").strip()
        if not v or v.lower() in {"none", "null", "false", "off", "disabled"}:
            return ""
        return v

    @property
    def effective_secret_key(self) -> str:
        return self.secret_key or self.jwt_secret

    @property
    def turnstile_site_key_clean(self) -> str:
        return self._clean_opt(self.turnstile_site_key)

    @property
    def turnstile_secret_key_clean(self) -> str:
        return self._clean_opt(self.turnstile_secret_key)

    @property
    def admin_pin_clean(self) -> str:
        return self._clean_opt(self.admin_pin)

    @property
    def admin_totp_secret_clean(self) -> str:
        return self._clean_opt(self.admin_totp_secret).upper()

    @property
    def turnstile_enabled(self) -> bool:
        return bool(self.turnstile_site_key_clean and self.turnstile_secret_key_clean)

    @property
    def two_factor_enabled(self) -> bool:
        return bool(self.admin_pin_clean or self.admin_totp_secret_clean)

    @property
    def allowed_origins_list(self) -> list[str]:
        cleaned = self._clean_opt(self.allowed_origins)
        return [o.strip().rstrip("/") for o in cleaned.split(",") if o.strip()]

    def ensure_dirs(self) -> None:
        self.bots_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if not settings.effective_secret_key:
        generated = secrets.token_urlsafe(48)
        settings.secret_key = generated
        settings.jwt_secret = generated
    return settings
