# Multi-stage Dockerfile for GuardURL CLIP ViT-B/32 Vision Brand Matcher (context: '.')
FROM python:3.11.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY services/vision-service/requirements.txt /build/requirements.txt
COPY libs/schemas /build/libs/schemas

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r /build/requirements.txt \
    && /opt/venv/bin/pip install --no-deps --no-build-isolation -e /build/libs/schemas

FROM python:3.11.11-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/services/vision-service:/app/libs/schemas/python" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLDEXTRACT_CACHE="/tmp/.tldextract_cache"

RUN groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY libs/schemas /app/libs/schemas
COPY services/vision-service /app/services/vision-service

RUN mkdir -p /tmp/.tldextract_cache && chown -R guardurl:guardurl /app /tmp/.tldextract_cache

USER guardurl

CMD ["python", "-c", "import app.matcher, app.handler; print('vision-service ready')"]
