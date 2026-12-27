"""Isolated security regression tests for the Render/FastAPI botpanel backend & templates."""

import io
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path

BOTPANEL_DIR = Path(__file__).resolve().parents[1]
APP_DIR = BOTPANEL_DIR / "app"


def _load_security_module():
    """Load app.security & app.config using minimal in-memory stubs when Docker deps aren't installed."""
    for mod_name in ("bcrypt", "httpx", "jwt", "fastapi", "pydantic", "pydantic_settings"):
        if mod_name in sys.modules:
            continue
        mod = types.ModuleType(mod_name)
        if mod_name == "bcrypt":
            mod.gensalt = lambda rounds=12: b"$2b$12$abcdefghijklmnopqrstuv"
            mod.hashpw = lambda p, s: b"$2b$12$abcdefghijklmnopqrstuv1234567890123456789012345678901"
            mod.checkpw = lambda p, h: False
        elif mod_name == "jwt":
            mod.PyJWTError = Exception
            mod.encode = lambda *a, **kw: "stub.jwt.token"
            mod.decode = lambda *a, **kw: {}
        elif mod_name == "fastapi":
            class HTTPException(Exception):
                def __init__(self, status_code: int, detail: str = "", headers=None):
                    super().__init__(detail)
                    self.status_code = status_code
                    self.detail = detail
                    self.headers = headers or {}

            class _Status:
                HTTP_400_BAD_REQUEST = 400
                HTTP_401_UNAUTHORIZED = 401
                HTTP_403_FORBIDDEN = 403
                HTTP_413_REQUEST_ENTITY_TOO_LARGE = 413
                HTTP_429_TOO_MANY_REQUESTS = 429

            mod.HTTPException = HTTPException
            mod.status = _Status
        elif mod_name == "pydantic":
            mod.Field = lambda default=None, **kw: default
        elif mod_name == "pydantic_settings":
            class BaseSettings:
                def __init__(self, **kwargs):
                    for k, v in self.__class__.__dict__.items():
                        if not k.startswith("_") and not callable(v) and not isinstance(v, (property, staticmethod)):
                            setattr(self, k, v)
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            mod.BaseSettings = BaseSettings
            mod.SettingsConfigDict = lambda **kw: {}
        sys.modules[mod_name] = mod

    sys.path.insert(0, str(BOTPANEL_DIR))
    import importlib
    return importlib.import_module("app.security")


class BotPanelSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sec = _load_security_module()

    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="botpanel-sec-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_blocked_env_keys_rejected(self) -> None:
        for key in ("LD_PRELOAD", "PYTHONSTARTUP", "PYTHONPATH", "PATH", "HOME", "BASH_ENV"):
            with self.assertRaises(Exception) as ctx:
                self.sec.validate_env_key(key)
            self.assertEqual(getattr(ctx.exception, "status_code", None), 400)
        self.assertEqual(self.sec.validate_env_key("BOT_TOKEN"), "BOT_TOKEN")

    def test_resolve_safe_path_blocks_traversal_and_symlinks(self) -> None:
        for bad in ("../etc/passwd", ".venv/bin/python", ".py_packages/evil.py", ".git/config", "foo\x00bar"):
            with self.assertRaises(Exception):
                self.sec.resolve_safe_path(self.tmpdir, bad)

        secret = Path(tempfile.gettempdir()) / f"host-secret-{os.getpid()}.txt"
        secret.write_text("SECRET", encoding="utf-8")
        try:
            link = self.tmpdir / "requirements.txt"
            os.symlink(secret, link)
            with self.assertRaises(Exception):
                self.sec.resolve_safe_path(self.tmpdir, "requirements.txt")
        finally:
            secret.unlink(missing_ok=True)

    def test_safe_extract_zip_blocks_zip_bomb_and_spoofed_ratio(self) -> None:
        # 1.2 MB of zeroes compresses down cleanly -> ratio > 100 must be blocked
        zip_path = self.tmpdir / "bomb.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bomb.txt", b"A" * (1_500_000))

        dest = self.tmpdir / "bot"
        dest.mkdir()
        with self.assertRaises(Exception) as ctx:
            self.sec.safe_extract_zip(zip_path, dest)
        self.assertIn(getattr(ctx.exception, "status_code", None), (400, 413))
        self.assertFalse((dest / "bomb.txt").exists())

    def test_sliding_window_rate_limiter_throttles(self) -> None:
        limiter = self.sec.SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
        for _ in range(3):
            limiter.check("actor:127.0.0.1")
        with self.assertRaises(Exception) as ctx:
            limiter.check("actor:127.0.0.1")
        self.assertEqual(getattr(ctx.exception, "status_code", None), 429)

    def test_static_hardening_invariants(self) -> None:
        auth_src = (APP_DIR / "auth.py").read_text(encoding="utf-8")
        self.assertNotIn('forwarded.split(",")[0]', auth_src)
        self.assertIn("if not sid:", auth_src)
        self.assertNotIn("decode_access_token(botpanel_session)", auth_src.split("async def get_optional_user")[1])

        main_src = (APP_DIR / "main.py").read_text(encoding="utf-8")
        self.assertIn('docs_url=None if _is_prod else "/api/docs"', main_src)
        self.assertIn('fetch_site == "cross-site"', main_src)

        api_src = (APP_DIR / "routes" / "api.py").read_text(encoding="utf-8")
        self.assertIn("manager.stop_bot", api_src.split("async def admin_ban_vcode")[1].split("async def admin_unban_vcode")[0])
        self.assertIn("_resolve_user_from_token(token)", api_src.split("async def stream_logs")[1])

        admin_html = (APP_DIR / "templates" / "admin.html").read_text(encoding="utf-8")
        self.assertNotRegex(admin_html, r"onclick=\"(?:terminateSession|removeIpBan)\(")

        reqs = (BOTPANEL_DIR / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("jinja2==3.1.6", reqs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
