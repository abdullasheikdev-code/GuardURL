"""Ethical, opt-in competitor API evaluation adapters for the Competitive Benchmark Lab.

Strictly respects vendor API terms, rate limits, and credential boundaries:
  * Disabled unless GUARDURL_BENCHMARK_LIVE_COMPETITORS=true and API keys are supplied via env.
  * Never simulates or fabricates competitor verdicts or response timings.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CompetitorEvalResult:
    platform: str
    status: str  # OK | NOT_CONFIGURED | DISABLED | RATE_LIMITED | UNAVAILABLE
    malicious_detected: bool | None
    latency_ms: float | None
    detail: str


class _BaseOptInAdapter:
    name: str = "base"
    env_key: str = ""
    min_interval_sec: float = 1.0

    def __init__(self) -> None:
        self._last_call = 0.0

    def _enabled(self) -> tuple[bool, str]:
        if os.environ.get("GUARDURL_BENCHMARK_LIVE_COMPETITORS", "false").strip().lower() != "true":
            return False, "Opt-in flag GUARDURL_BENCHMARK_LIVE_COMPETITORS=true not set"
        key = os.environ.get(self.env_key, "").strip()
        if not key or key.startswith("replace-with-"):
            return False, f"{self.env_key} not configured"
        return True, key

    def _respect_rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_call
        if elapsed < self.min_interval_sec:
            time.sleep(self.min_interval_sec - elapsed)
        self._last_call = time.monotonic()


class VirusTotalBenchmarkAdapter(_BaseOptInAdapter):
    name = "virustotal"
    env_key = "VIRUSTOTAL_API_KEY"
    min_interval_sec = 15.5  # Public free-tier courtesy limit (4 req/min)

    def evaluate(self, url: str) -> CompetitorEvalResult:
        ok, info = self._enabled()
        if not ok:
            return CompetitorEvalResult(self.name, "NOT_CONFIGURED" if "not configured" in info else "DISABLED", None, None, info)
        self._respect_rate_limit()
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": info, "Accept": "application/json"},
            method="GET",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                data = json.loads(resp.read(128_000).decode("utf-8"))
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
            mal = int(stats.get("malicious", 0))
            return CompetitorEvalResult(self.name, "OK", mal >= 2, ms, f"{mal} malicious vendor hits")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return CompetitorEvalResult(self.name, "OK", False, round((time.perf_counter() - t0) * 1000.0, 2), "Not indexed")
            if err.code == 429:
                return CompetitorEvalResult(self.name, "RATE_LIMITED", None, None, "HTTP 429")
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, f"HTTP {err.code}")
        except (TimeoutError, OSError, ValueError) as exc:
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, exc.__class__.__name__)


class UrlScanBenchmarkAdapter(_BaseOptInAdapter):
    name = "urlscan_io"
    env_key = "URLSCAN_API_KEY"
    min_interval_sec = 2.0

    def evaluate(self, url: str) -> CompetitorEvalResult:
        ok, info = self._enabled()
        if not ok:
            return CompetitorEvalResult(self.name, "NOT_CONFIGURED" if "not configured" in info else "DISABLED", None, None, info)
        self._respect_rate_limit()
        host = urllib.parse.urlsplit(url).hostname or ""
        req = urllib.request.Request(
            f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(host)}&size=1",
            headers={"API-Key": info, "Accept": "application/json"},
            method="GET",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                data = json.loads(resp.read(128_000).decode("utf-8"))
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            hits = data.get("results") or []
            if not hits:
                return CompetitorEvalResult(self.name, "OK", False, ms, "No recent URLScan search record")
            verdict_score = int((((hits[0].get("verdicts") or {}).get("overall") or {}).get("score")) or 0)
            return CompetitorEvalResult(self.name, "OK", verdict_score >= 50, ms, f"URLScan overall score={verdict_score}")
        except urllib.error.HTTPError as err:
            if err.code == 429:
                return CompetitorEvalResult(self.name, "RATE_LIMITED", None, None, "HTTP 429")
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, f"HTTP {err.code}")
        except (TimeoutError, OSError, ValueError) as exc:
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, exc.__class__.__name__)


class UrlVoidBenchmarkAdapter(_BaseOptInAdapter):
    name = "urlvoid_apivoid"
    env_key = "APIVOID_API_KEY"
    min_interval_sec = 2.0

    def evaluate(self, url: str) -> CompetitorEvalResult:
        ok, info = self._enabled()
        if not ok:
            return CompetitorEvalResult(self.name, "NOT_CONFIGURED" if "not configured" in info else "DISABLED", None, None, info)
        self._respect_rate_limit()
        host = urllib.parse.urlsplit(url).hostname or ""
        req = urllib.request.Request(
            f"https://endpoint.apivoid.com/urlrep/v1/pay-as-you-go/?key={urllib.parse.quote(info)}&url={urllib.parse.quote(url)}",
            headers={"Accept": "application/json"},
            method="GET",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                data = json.loads(resp.read(128_000).decode("utf-8"))
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            det = int((((data.get("data") or {}).get("report") or {}).get("blacklists") or {}).get("detections") or 0)
            return CompetitorEvalResult(self.name, "OK", det > 0, ms, f"Blacklist detections={det} host={host}")
        except urllib.error.HTTPError as err:
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, f"HTTP {err.code}")
        except (TimeoutError, OSError, ValueError) as exc:
            return CompetitorEvalResult(self.name, "UNAVAILABLE", None, None, exc.__class__.__name__)


def inspect_competitor_readiness() -> dict[str, dict[str, str]]:
    """Report real runtime availability of opt-in competitor benchmark integrations without hitting APIs."""
    live_flag = os.environ.get("GUARDURL_BENCHMARK_LIVE_COMPETITORS", "false").strip().lower() == "true"
    out: dict[str, dict[str, str]] = {}
    for cls in (VirusTotalBenchmarkAdapter, UrlScanBenchmarkAdapter, UrlVoidBenchmarkAdapter):
        adapter = cls()
        val = os.environ.get(adapter.env_key, "").strip()
        has_key = bool(val and not val.startswith("replace-with-"))
        status = "READY" if (live_flag and has_key) else ("KEY_PRESENT_OPT_IN_DISABLED" if has_key else "NOT_CONFIGURED")
        out[adapter.name] = {
            "env_var": adapter.env_key,
            "status": status,
        }
    return out
