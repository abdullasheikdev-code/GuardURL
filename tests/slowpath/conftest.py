"""Load the three same-named ``app`` packages under unique aliases so one pytest run covers all."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(alias: str, service: str) -> None:
    pkg_dir = ROOT / "services" / service / "app"
    spec = importlib.util.spec_from_file_location(
        alias, pkg_dir / "__init__.py", submodule_search_locations=[str(pkg_dir)]
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)


_load("aw", "analysis-workers")
_load("sbx", "sandbox-service")
_load("vis", "vision-service")

PUBLIC_IP = "93.184.216.34"  # documentation-style public address used only with fake resolvers


def make_scan_event(**overrides: object) -> dict:
    event = {
        "schema_version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "tenant_id": str(uuid.uuid4()),
        "url_hash": "a" * 64,
        "occurred_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "trace_id": "trace-test-1",
        "scan_id": str(uuid.uuid4()),
        "raw_url": "http://paypa1-login.example.test/verify",
        "normalized_host": "paypa1-login.example.test",
        "verdict": "SUSPICIOUS",
        "risk_score": 0.55,
        "scan_stage": "FAST_PATH",
        "lexical_features": {"url_length": 40.0},
    }
    event.update(overrides)
    return event


@pytest.fixture
def scan_event() -> dict:
    return make_scan_event()
