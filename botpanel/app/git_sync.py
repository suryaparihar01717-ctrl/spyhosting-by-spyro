"""GitHub FILES_REPO restore/commit sync and Telegram Bot API HTTPS crash notifications."""

import asyncio
import base64
import io
import logging
import os
import shutil
import stat
import tempfile
import tarfile
from pathlib import Path

import httpx

from app.config import get_settings

log = logging.getLogger("botpanel.git_sync")


def normalize_repo_slug(repo: str) -> str:
    cleaned = repo.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("https://") or cleaned.startswith("http://"):
        parts = cleaned.rstrip("/").split("github.com/")[-1]
        if parts.endswith(".git"):
            parts = parts[:-4]
        return parts.strip("/")
    return cleaned.removesuffix(".git").strip("/")


def _github_headers(token: str) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "SpyHosting-Render/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _copy_tree(src: Path, dst: Path) -> int:
    copied = 0
    for root, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "__pycache__"}]
        rel_root = Path(root).relative_to(src)
        (dst / rel_root).mkdir(parents=True, exist_ok=True)
        for fname in files:
            s_file = Path(root) / fname
            if s_file.is_symlink():
                continue
            d_file = dst / rel_root / fname
            shutil.copy2(s_file, d_file)
            copied += 1
    return copied


async def restore_repo_into_bots_dir(bots_dir: Path) -> bool:
    """Shallow-clone FILES_REPO (with HTTPS tarball fallback) and restore bots/<bot_id>/ files into /tmp/bots/."""
    settings = get_settings()
    slug = normalize_repo_slug(settings.files_repo)
    token = settings.files_token.strip()
    if not slug or not token:
        return False

    tmp_root = Path(tempfile.mkdtemp(prefix="files_repo_", dir="/tmp"))
    repo_dir = tmp_root / "repo"
    askpass_path = tmp_root / "askpass.sh"

    try:
        # Never embed FILES_TOKEN inside CLI args or remote URLs; supply via GIT_ASKPASS.
        askpass_path.write_text(
            '#!/bin/sh\ncase "$1" in\n  *Username*) printf "x-access-token\\n" ;;\n  *) printf "%s\\n" "$GIT_FILES_TOKEN" ;;\nesac\n',
            encoding="utf-8",
        )
        askpass_path.chmod(stat.S_IRUSR | stat.S_IXUSR)

        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": "/tmp",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": str(askpass_path),
            "GIT_FILES_TOKEN": token,
        }
        clone_url = f"https://github.com/{slug}.git"
        proc = await asyncio.create_subprocess_exec(
            "git",
            "clone",
            "--depth",
            "1",
            clone_url,
            str(repo_dir),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            stderr = b"git clone timed out"

        if proc.returncode != 0 or not repo_dir.exists():
            log.warning(
                "Shallow git clone failed (%s); falling back to GitHub HTTPS tarball.",
                stderr.decode("utf-8", errors="replace").strip(),
            )
            ok = await _download_github_tarball(slug, token, repo_dir)
            if not ok:
                return False

        # Support both `bots/<bot_id>/...` and top-level `<bot_id>/...` layouts in FILES_REPO.
        bots_root = repo_dir / "bots" if (repo_dir / "bots").is_dir() else repo_dir
        restored_files = 0
        for child in bots_root.iterdir():
            if not child.is_dir() or child.name.startswith("."):
                continue
            target_bot_dir = bots_dir / child.name
            target_bot_dir.mkdir(parents=True, exist_ok=True)
            restored_files += _copy_tree(child, target_bot_dir)

        log.info("Restored %d files from FILES_REPO '%s' into %s.", restored_files, slug, bots_dir)
        return True
    except Exception as exc:
        log.warning("Failed restoring from FILES_REPO '%s': %s", slug, exc)
        return False
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


async def _download_github_tarball(slug: str, token: str, dest_dir: Path) -> bool:
    url = f"https://api.github.com/repos/{slug}/tarball"
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
            resp = await client.get(url, headers=_github_headers(token))
            if resp.status_code != 200:
                log.warning("GitHub tarball fallback returned HTTP %d", resp.status_code)
                return False
            data = resp.content
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                rel = Path(*parts[1:])
                if any(p in {"..", ""} for p in rel.parts):
                    continue
                target = (dest_dir / rel).resolve()
                if dest_dir.resolve() not in target.parents:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f:
                    with open(target, "wb") as out:
                        shutil.copyfileobj(src_f, out)
        return True
    except Exception as exc:
        log.warning("Tarball fallback failed for '%s': %s", slug, exc)
        return False


async def commit_file_to_repo(bot_id: str, rel_path: str, content_bytes: bytes, message: str | None = None) -> bool:
    """Create or update a file under bots/<bot_id>/<rel_path> in FILES_REPO via GitHub Contents API."""
    settings = get_settings()
    slug = normalize_repo_slug(settings.files_repo)
    token = settings.files_token.strip()
    if not slug or not token:
        return False

    repo_path = f"bots/{bot_id}/{rel_path.lstrip('/')}"
    api_url = f"https://api.github.com/repos/{slug}/contents/{repo_path}"
    headers = _github_headers(token)
    encoded = base64.b64encode(content_bytes).decode("ascii")

    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            sha: str | None = None
            get_resp = await client.get(api_url, headers=headers)
            if get_resp.status_code == 200:
                sha = get_resp.json().get("sha")

            body: dict = {
                "message": message or f"Update {repo_path} via SpyHosting",
                "content": encoded,
            }
            if sha:
                body["sha"] = sha

            put_resp = await client.put(api_url, headers=headers, json=body)
            if put_resp.status_code in (200, 201):
                return True
            log.warning("GitHub commit failed (%d) for %s: %s", put_resp.status_code, repo_path, put_resp.text[:240])
            return False
    except Exception as exc:
        log.warning("GitHub commit exception for %s: %s", repo_path, exc)
        return False


async def delete_file_from_repo(bot_id: str, rel_path: str) -> bool:
    """Delete a file from FILES_REPO via GitHub Contents API if present."""
    settings = get_settings()
    slug = normalize_repo_slug(settings.files_repo)
    token = settings.files_token.strip()
    if not slug or not token:
        return False

    repo_path = f"bots/{bot_id}/{rel_path.lstrip('/')}"
    api_url = f"https://api.github.com/repos/{slug}/contents/{repo_path}"
    headers = _github_headers(token)
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            get_resp = await client.get(api_url, headers=headers)
            if get_resp.status_code != 200:
                return False
            sha = get_resp.json().get("sha")
            if not sha:
                return False
            del_resp = await client.request(
                "DELETE",
                api_url,
                headers=headers,
                json={"message": f"Delete {repo_path} via SpyHosting", "sha": sha},
            )
            return del_resp.status_code in (200, 204)
    except Exception as exc:
        log.warning("GitHub delete exception for %s: %s", repo_path, exc)
        return False


async def send_telegram_alert(
    bot_name: str,
    reason: str,
    exit_code: int | None,
    tail_lines: list[str],
) -> bool:
    """Send crash loop or hard memory kill alert via Telegram Bot API over HTTPS."""
    settings = get_settings()
    token = settings.telegram_bot_token.strip()
    chat_id = settings.telegram_chat_id.strip()
    if not token or not chat_id:
        return False

    snippet = "\n".join(tail_lines[-15:]) if tail_lines else "(no log output)"
    if len(snippet) > 3000:
        snippet = snippet[-3000:]

    text = (
        f"[SpyHosting Alert] {bot_name}\n"
        f"Reason: {reason}\n"
        f"Exit code: {exit_code if exit_code is not None else 'N/A'}\n\n"
        f"Last 15 log lines:\n{snippet}"
    )

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                url,
                json={
                    "chat_id": chat_id,
                    "text": text[:4096],
                    "disable_web_page_preview": True,
                },
            )
            if resp.status_code != 200:
                log.warning("Telegram alert returned HTTP %d: %s", resp.status_code, resp.text[:200])
                return False
            return True
    except Exception as exc:
        log.warning("Telegram alert failed: %s", exc)
        return False
