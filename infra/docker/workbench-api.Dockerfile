# Multi-stage Dockerfile for GuardURL Workbench / Observatory API (context: '.')
FROM python:3.11.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*

COPY scripts/requirements-workbench.txt /build/requirements.txt
COPY ml/features /build/ml/features
COPY libs/schemas /build/libs/schemas

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /build/requirements.txt \
    && /opt/venv/bin/pip install --no-deps /build/ml/features /build/libs/schemas

FROM python:3.11.11-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app:/app/libs/schemas/python" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLDEXTRACT_CACHE="/tmp/.tldextract_cache" \
    GUARDURL_ENV=production

RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/* \
    && groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY ml /app/ml
COPY libs /app/libs
COPY services/analysis-workers /app/services/analysis-workers
COPY services/inference-service /app/services/inference-service
COPY services/file-analyzer /app/services/file-analyzer
COPY docs /app/docs
COPY README.md /app/README.md
COPY scripts /app/scripts

RUN mkdir -p /tmp/.tldextract_cache \
    && /opt/venv/bin/python -c "import lightgbm, shap, onnxruntime, joblib; from guardurl_features import extract; extract(['https://example.com'])" \
    && chown -R guardurl:guardurl /app /tmp/.tldextract_cache

USER guardurl
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
  CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\",\"8000\")}/api/v1/contracts', timeout=2)"]

CMD ["sh", "-c", "python /app/scripts/fetch_artifacts.py || true; exec uvicorn scripts.workbench_api:app --host 0.0.0.0 --port ${PORT:-8000}"]
