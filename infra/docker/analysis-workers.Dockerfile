# Multi-stage Dockerfile for GuardURL Phase 5 Slow-Path Analysis Workers (context: '.')
FROM python:3.11.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*

COPY services/analysis-workers/requirements.txt /build/requirements.txt
COPY ml/features /build/ml/features
COPY libs/schemas /build/libs/schemas

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /build/requirements.txt \
    && /opt/venv/bin/pip install --no-deps /build/ml/features /build/libs/schemas

FROM python:3.11.11-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/services/analysis-workers:/app/libs/schemas/python" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLDEXTRACT_CACHE="/tmp/.tldextract_cache"

RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/* \
    && groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY ml/features /app/ml/features
COPY libs/schemas /app/libs/schemas
COPY ml/export /app/ml/export
COPY services/analysis-workers /app/services/analysis-workers

RUN mkdir -p /tmp/.tldextract_cache \
    && /opt/venv/bin/python -c "import lightgbm, shap; from guardurl_features import extract; extract(['https://example.com'])" \
    && chown -R guardurl:guardurl /app /tmp/.tldextract_cache

USER guardurl
WORKDIR /app/services/analysis-workers

CMD ["python", "-m", "app"]
