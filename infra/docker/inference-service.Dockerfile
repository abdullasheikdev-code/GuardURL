# Multi-stage Dockerfile for GuardURL Phase 3 inference-service (<25ms p99 ONNX fast path)
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*

COPY services/inference-service/requirements.txt /build/requirements.txt
COPY ml/features /build/ml/features
COPY libs/schemas /build/libs/schemas

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /build/requirements.txt \
    && /opt/venv/bin/pip install --no-deps /build/ml/features /build/libs/schemas

FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/services/inference-service:/app/libs/schemas/python" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLDEXTRACT_CACHE="/tmp/.tldextract_cache"

RUN groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY ml/features /app/ml/features
COPY libs/schemas /app/libs/schemas
COPY ml/export /app/ml/export
COPY scripts/fetch_artifacts.py /app/scripts/fetch_artifacts.py
COPY scripts/fetch_artifacts_s3.sh /app/scripts/fetch_artifacts_s3.sh
COPY services/inference-service /app/services/inference-service

# Warm tldextract public suffix snapshot into image cache for zero-network runtime
RUN mkdir -p /tmp/.tldextract_cache \
    && /opt/venv/bin/python -c "from guardurl_features import extract; extract(['https://example.com'])" \
    && chown -R guardurl:guardurl /app /tmp/.tldextract_cache

USER guardurl

EXPOSE 8001

HEALTHCHECK --interval=10s --timeout=3s --retries=5 --start-period=5s \
  CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\",\"8001\")}/healthz', timeout=2)"]

CMD ["sh", "-c", "python /app/scripts/fetch_artifacts.py --strict && exec uvicorn app.main:app --app-dir /app/services/inference-service --host 0.0.0.0 --port ${PORT:-8001} --workers ${INFERENCE_WORKERS:-1} --no-access-log"]
