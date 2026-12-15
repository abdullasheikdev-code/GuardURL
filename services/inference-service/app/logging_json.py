"""Structured JSON logging and URL/secret redaction helpers (docs/CONVENTIONS.md Section 6)."""

from __future__ import annotations

import json
import logging
import queue
import re
from contextvars import ContextVar
from datetime import datetime, timezone
from logging.handlers import QueueHandler, QueueListener
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_TRACE_ID_CTX: ContextVar[str] = ContextVar("trace_id", default="-")
_TENANT_ID_CTX: ContextVar[str] = ContextVar("tenant_id", default="-")
_SCAN_ID_CTX: ContextVar[str] = ContextVar("scan_id", default="-")

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "code",
        "id_token",
        "jwt",
        "key",
        "pass",
        "password",
        "passwd",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sig",
        "signature",
        "token",
    }
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_APIKEY_RE = re.compile(r"\bgurl_live_[A-Za-z0-9\-_]{8,}\b")
_CRED_URI_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s]*):([^@/\s]+)@")


def set_log_context(*, trace_id: str = "-", tenant_id: str = "-", scan_id: str = "-") -> None:
    """Bind request correlation identifiers to structured logging context."""
    _TRACE_ID_CTX.set(trace_id)
    _TENANT_ID_CTX.set(tenant_id)
    _SCAN_ID_CTX.set(scan_id)


def redact_sensitive_text(text: str) -> str:
    """Mask bearer tokens, raw API keys, and credentialed URIs from arbitrary strings."""
    masked = _BEARER_RE.sub(r"\1[REDACTED]", text)
    masked = _APIKEY_RE.sub("gurl_live_[REDACTED]", masked)
    masked = _CRED_URI_RE.sub(r"\1***:***@", masked)
    return masked


def sanitize_url_for_log(raw_url: str) -> str:
    """Strip URL userinfo credentials and sensitive query parameter values before logging."""
    if not raw_url:
        return ""
    candidate = raw_url.strip()
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return redact_sensitive_text(candidate[:256])

    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"***:***@{hostport}"

    query = parts.query
    if query:
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(query, keep_blank_values=True):
            if k.lower() in _SENSITIVE_QUERY_KEYS:
                redacted_pairs.append((k, "REDACTED"))
            else:
                redacted_pairs.append((k, v))
        query = urlencode(redacted_pairs, doseq=True)

    cleaned = urlunsplit((parts.scheme.lower(), netloc, parts.path, query, ""))
    return redact_sensitive_text(cleaned)


class JsonLogFormatter(logging.Formatter):
    """Emit structured JSON log records compatible with SOC/ELK/Loki ingestion."""

    def __init__(self, service_name: str = "inference-service") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": self.service_name,
            "logger": record.name,
            "trace_id": getattr(record, "trace_id", _TRACE_ID_CTX.get()),
            "tenant_id": getattr(record, "tenant_id", _TENANT_ID_CTX.get()),
            "scan_id": getattr(record, "scan_id", _SCAN_ID_CTX.get()),
            "message": redact_sensitive_text(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            for key, val in extra_fields.items():
                if isinstance(val, str):
                    payload[key] = redact_sensitive_text(val)
                else:
                    payload[key] = val
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, separators=(",", ":"), default=str)


class _ContextQueueHandler(QueueHandler):
    """Capture correlation contextvars before handing off JSON formatting to background thread."""

    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        if not hasattr(record, "trace_id"):
            record.trace_id = _TRACE_ID_CTX.get()
        if not hasattr(record, "tenant_id"):
            record.tenant_id = _TENANT_ID_CTX.get()
        if not hasattr(record, "scan_id"):
            record.scan_id = _SCAN_ID_CTX.get()
        return record


_LOG_LISTENER: QueueListener | None = None


def configure_json_logging(level: str = "INFO") -> logging.Logger:
    """Configure non-blocking async-queue structured JSON logger without leaking secrets."""
    global _LOG_LISTENER
    logger = logging.getLogger("guardurl.inference")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(JsonLogFormatter("inference-service"))
        log_queue: queue.SimpleQueue[logging.LogRecord] = queue.SimpleQueue()
        q_handler = _ContextQueueHandler(log_queue)
        logger.addHandler(q_handler)
        _LOG_LISTENER = QueueListener(log_queue, stream_handler, respect_handler_level=True)
        _LOG_LISTENER.start()
    logger.propagate = False
    return logger
