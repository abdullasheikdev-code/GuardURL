# Multi-stage Dockerfile for GuardURL Phase 7 RAG Security Copilot Service (context: '.')
FROM python:3.11.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY services/copilot-service/requirements.txt /build/requirements.txt

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /build/requirements.txt

FROM python:3.11.11-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/services/copilot-service" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GUARDURL_ENV=production

RUN groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY services/copilot-service /app/services/copilot-service
RUN chown -R guardurl:guardurl /app

USER guardurl
EXPOSE 8095

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
  CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\",\"8095\")}/healthz', timeout=2)"]

CMD ["sh", "-c", "exec uvicorn app.main:app --app-dir /app/services/copilot-service --host 0.0.0.0 --port ${PORT:-8095}"]
