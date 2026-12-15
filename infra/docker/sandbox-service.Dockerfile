# Isolated Playwright DOM/Screenshot Sandbox Container (no ML dependencies; context: '.')
FROM mcr.microsoft.com/playwright/python:v1.50.0-noble AS runtime

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app/services/sandbox-service:/app/libs/schemas/python" \
    TLDEXTRACT_CACHE="/tmp/.tldextract_cache"

WORKDIR /app

COPY services/sandbox-service/requirements.txt /app/requirements.txt
COPY libs/schemas /app/libs/schemas
COPY services/sandbox-service /app/services/sandbox-service

RUN pip install --no-cache-dir -r /app/requirements.txt \
    && pip install --no-cache-dir --no-deps --no-build-isolation -e /app/libs/schemas \
    && groupadd --system guardurl && useradd --system --gid guardurl --home-dir /app guardurl \
    && mkdir -p /tmp/.tldextract_cache \
    && chown -R guardurl:guardurl /app /tmp/.tldextract_cache

USER guardurl

CMD ["python", "-c", "import app.capture, app.handler; print('sandbox-service ready')"]
