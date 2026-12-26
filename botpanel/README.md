# SpyHosting (Render Free Web Service + Neon Postgres)

Self-hosted Python bot hosting panel built with FastAPI, `asyncpg` (Neon Postgres), `psutil`, Jinja2, HTMX, and WebSocket live log streaming.

## Folder Structure

```text
botpanel/
├── .env.example          # Environment variable reference
├── render.yaml           # Render Blueprint (free Docker web service)
├── requirements.txt      # Pinned Python 3.11 dependencies (asyncpg, httpx, FastAPI, psutil)
├── Dockerfile            # Non-root Python 3.11 slim image (port $PORT, 1 uvicorn worker)
└── app/
    ├── config.py         # Settings, ephemeral paths (/tmp/bots, /var/log/bots), RAM/bot caps
    ├── models.py         # Domain dataclasses and asyncpg record mappers
    ├── db.py             # Neon asyncpg pool (min=1, max=3, 5x 2s startup retries, read-only fallback)
    ├── git_sync.py       # GitHub FILES_REPO restore/commit sync + Telegram HTTPS crash alerts
    ├── security.py       # bcrypt, JWT, rate limit, path/zip guard, quota, redaction
    ├── auth.py           # /auth/login, /auth/logout, proxy-aware httpOnly session cookie
    ├── manager.py        # Subprocess manager, /var/log/bots rotation, psutil RAM watchdog
    ├── cli.py            # Async init-db, create-admin, seed commands
    ├── main.py           # FastAPI app, instant /healthz, ordered Render boot sequence, SIGTERM handler
    ├── routes/
    │   ├── api.py        # REST JSON API + WS /bots/{id}/logs + GitHub file persistence
    │   └── views.py      # Jinja2 + HTMX server-rendered views
    └── templates/        # Panel UI templates
```

## Deploy on Render

### 1. Create a Neon Postgres Database
1. Create a project in [Neon](https://neon.tech) (free tier).
2. In **Connection Details**, toggle **Connection pooling** ON so the hostname includes `-pooler` (for example: `ep-example-pooler.us-west-2.aws.neon.tech`).
3. Ensure the connection string includes `?sslmode=require`:
   ```text
   postgresql://USER:PASSWORD@ep-xxxx-pooler.us-west-2.aws.neon.tech/neondb?sslmode=require
   ```
4. SpyHosting connects with `asyncpg` (`min_size=1`, `max_size=3`, `command_timeout=10`) and retries 5 times (2s backoff) on cold start. If Neon is asleep or unreachable, `/healthz` still returns `200 ok` and the panel operates in `DB Read-Only` mode until Postgres reconnects.

### 2. Deploy the Docker Web Service on Render
1. Push your repository to GitHub (the repo root includes `render.yaml` pointing to `botpanel/Dockerfile`, or use `botpanel/render.yaml` if deploying `botpanel/` standalone).
2. In the **Render Dashboard**, choose **New + -> Blueprint** (or **New + -> Web Service** with **Docker** runtime, **Oregon** region, **Free** plan, **Health Check Path:** `/healthz`, **Auto-Deploy:** `Off`).
3. Configure all required **Environment Variables** in the Render Dashboard:

| Variable | Value / Description |
| :--- | :--- |
| `DATABASE_URL` | Neon pooled Postgres connection string (`...-pooler...sslmode=require`) |
| `SECRET_KEY` | Auto-generated in `render.yaml` (`generateValue: true`) |
| `ADMIN_EMAIL` | Admin sign-in email (seeded on first boot when `users` is empty) |
| `ADMIN_PASSWORD` | Strong admin password (min 8 characters) |
| `ALLOWED_ORIGINS` | Optional comma-separated allowed origins for strict CORS/CSRF validation |
| `TURNSTILE_SITE_KEY` | Optional Cloudflare Turnstile site key (falls back to built-in math check if empty) |
| `TURNSTILE_SECRET_KEY` | Optional Cloudflare Turnstile secret key |
| `ADMIN_PIN` | Optional static security PIN checked on Admin login |
| `ADMIN_TOTP_SECRET` | Optional Base32 TOTP secret (RFC 6238) checked on Admin login |
| `FILES_REPO` | Private GitHub repo (`owner/bot-files-backup`) used to backup/restore `/tmp/bots` |
| `FILES_TOKEN` | GitHub PAT (`Contents: Read & Write` scoped to `FILES_REPO`) |
| `TELEGRAM_BOT_TOKEN` | Bot token from `@BotFather` for HTTPS crash/OOM alerts |
| `TELEGRAM_CHAT_ID` | Telegram user/group/channel chat ID to receive alerts |
| `MAX_BOTS` | `1` (hard concurrency cap for Render Free Tier 0.1 CPU / 512 MB RAM) |
| `RAM_SOFT_MB` | `380` (logs warning when container RSS reaches 380 MB) |
| `RAM_HARD_MB` | `450` (triggers `SIGTERM` -> 5s -> `SIGKILL` + Telegram alert) |

> **Zero Runtime Downloads:** Everything is installed at Docker build time via `requirements.txt`. If a bot needs extra packages, add them to `requirements.txt` (or pre-built `.whl` files into `/app/wheels`) before building the image.

### 3. Prevent Free-Tier Spin-Down (`cron-job.org` Keepalive)
Render Free web services sleep after 15 minutes of inactivity. To keep your panel and active bot awake:
1. Create a free account at [cron-job.org](https://cron-job.org).
2. Click **Create Cronjob**:
   - **Title:** `SpyHosting Keepalive`
   - **URL:** `https://<your-render-service>.onrender.com/healthz`
   - **Execution schedule:** Every **5 minutes** (`*/5 * * * *`)
   - **Request method:** `GET`
3. `/healthz` returns `200 ok` immediately from memory with zero database queries, so keepalive pings never wake or tax your Neon compute quota unnecessarily.

## Persistence & Ephemeral Disk Layout

- **Postgres (`Neon`)**: Users, bots, env vars (`bot_env`), schedules (`schedules`), logs summary (`logs`), and bot file contents (`bot_files.content`).
- **GitHub (`FILES_REPO`)**: Shallow-cloned (or tarball fallback) on boot into `/tmp/bots/<bot_id>/` and updated via HTTPS on every file edit/upload/delete.
- **Ephemeral Logs**: Streamed live over WebSocket and written to `/var/log/bots/<bot_id>.log` (`5 MB x 2` rotation).
- **Graceful Shutdown**: On Render redeploy/restart (`SIGTERM`), all running bot process groups receive `SIGTERM`, wait up to 5 seconds, and receive `SIGKILL` if still alive before container exit.
