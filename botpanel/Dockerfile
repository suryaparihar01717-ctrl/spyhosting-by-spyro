FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Install minimal runtime tools at build time only (zero apt/pip at runtime)
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Non-root user `app` and ephemeral writable directories (/tmp and /var/log/bots)
RUN groupadd --system app \
    && useradd --system --gid app --home-dir /tmp --shell /usr/sbin/nologin app \
    && mkdir -p /app /app/wheels /tmp/bots /var/log/bots \
    && chown -R app:app /app /tmp/bots /var/log/bots

WORKDIR /app

# Separate cached dependency layer
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY --chown=app:app app ./app

ENV HOST=0.0.0.0 \
    PORT=8000 \
    BOTS_DIR=/tmp/bots \
    LOGS_DIR=/var/log/bots \
    WHEELS_DIR=/app/wheels

USER app

EXPOSE 8000

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --timeout-keep-alive 75 --proxy-headers"]
