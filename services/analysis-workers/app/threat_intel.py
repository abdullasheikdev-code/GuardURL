"""Threat intelligence & registry provider adapters (Part 5).

Supports:
  * URLhaus (abuse.ch, URLHAUS_AUTH_KEY)
  * PhishTank (PHISHTANK_API_KEY, optional PHISHTANK_USER_AGENT)
  * OpenPhish (local community feed snapshot or configured URL)
  * Google Safe Browsing v4 (GOOGLE_SAFE_BROWSING_API_KEY)
  * VirusTotal v3 URL lookup (VIRUSTOTAL_API_KEY)
  * RDAP Domain Registry (https://rdap.org/domain/{domain})
  * Certificate Transparency (crt.sh, optional opt-in)

Invariants:
  * All secrets/keys read strictly from environment variables and never logged or returned.
  * Distinct explicit statuses: CONFIRMED_MALICIOUS, CONFIRMED_CLEAN, NO_MATCH,
    UNAVAILABLE, AUTH_FAILED, RATE_LIMITED, STALE, NOT_CONFIGURED.
  * A clean verdict from one provider NEVER overrides confirmed malicious evidence from another.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

ProviderStatus = Literal[
    "CONFIRMED_MALICIOUS",
    "CONFIRMED_CLEAN",
    "NO_MATCH",
    "UNAVAILABLE",
    "AUTH_FAILED",
    "RATE_LIMITED",
    "STALE",
    "NOT_CONFIGURED",
]

# HttpTransport: (method, url, headers_dict, body_bytes|None, timeout_sec) -> (status_code, raw_bytes)
HttpTransport = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]]

_TIMEOUT_SEC = 2.5
_CACHE_TTL_SEC = 900.0
_ROOT_DIR = Path(__file__).resolve().parents[3]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(2_500_000)
    except urllib.error.HTTPError as err:
        return int(err.code), err.read(64_000) if hasattr(err, "read") else b""


@dataclass(frozen=True, slots=True)
class ProviderResult:
    provider: str
    status: ProviderStatus
    confidence: int
    evidence: str
    timestamp: str
    freshness_seconds: int = 0
    threat_type: str | None = None
    metadata: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
            "freshness_seconds": self.freshness_seconds,
            "threat_type": self.threat_type,
        }


class _TTLCache:
    def __init__(self, ttl_seconds: float = _CACHE_TTL_SEC, max_items: int = 2048) -> None:
        self._ttl = ttl_seconds
        self._max = max_items
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, ProviderResult]] = {}

    def get(self, key: str) -> ProviderResult | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            created_mono, val = entry
            age = int(max(0.0, now - created_mono))
            if age > self._ttl:
                return ProviderResult(
                    provider=val.provider,
                    status="STALE" if val.status in {"CONFIRMED_CLEAN", "NO_MATCH"} else val.status,
                    confidence=val.confidence,
                    evidence=f"{val.evidence} (cached {age}s ago)",
                    timestamp=val.timestamp,
                    freshness_seconds=age,
                    threat_type=val.threat_type,
                    metadata=val.metadata,
                )
            return ProviderResult(
                provider=val.provider,
                status=val.status,
                confidence=val.confidence,
                evidence=val.evidence,
                timestamp=val.timestamp,
                freshness_seconds=age,
                threat_type=val.threat_type,
                metadata=val.metadata,
            )

    def put(self, key: str, result: ProviderResult) -> None:
        if result.status in {"UNAVAILABLE", "NOT_CONFIGURED", "RATE_LIMITED", "AUTH_FAILED"}:
            return
        with self._lock:
            self._store[key] = (time.monotonic(), result)
            if len(self._store) > self._max:
                oldest = next(iter(self._store))
                self._store.pop(oldest, None)


_INTEL_CACHE = _TTLCache()


def _is_placeholder_key(val: str) -> bool:
    v = val.strip()
    return not v or v.startswith("replace-with-")


def _call_with_retry(
    transport: HttpTransport,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    *,
    retries: int = 1,
) -> tuple[int, bytes]:
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            code, raw = transport(method, url, headers, body, _TIMEOUT_SEC)
            if code >= 500 and attempt < retries:
                time.sleep(0.15)
                continue
            return code, raw
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(0.15)
                continue
    raise OSError(f"provider transport error: {last_exc.__class__.__name__ if last_exc else 'unknown'}")


class UrlhausProvider:
    name = "urlhaus"

    def __init__(self, auth_key: str | None = None, transport: HttpTransport = default_http_transport) -> None:
        raw_key = auth_key if auth_key is not None else os.environ.get("URLHAUS_AUTH_KEY", "")
        self._key = "" if _is_placeholder_key(raw_key) else raw_key.strip()
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if not self._key:
            return ProviderResult(
                self.name, "NOT_CONFIGURED", 0, "URLHAUS_AUTH_KEY not configured", _now_iso()
            )
        cache_key = f"{self.name}:{url}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached
        try:
            code, raw = _call_with_retry(
                self._transport,
                "POST",
                "https://urlhaus-api.abuse.ch/v1/url/",
                {"Auth-Key": self._key, "Content-Type": "application/x-www-form-urlencoded"},
                urllib.parse.urlencode({"url": url}).encode("utf-8"),
            )
        except OSError as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"URLhaus unreachable ({exc})", _now_iso())

        if code in {401, 403}:
            return ProviderResult(self.name, "AUTH_FAILED", 0, "URLhaus API authentication failed", _now_iso())
        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "URLhaus API rate limit exceeded", _now_iso())
        if code >= 500 or code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"URLhaus HTTP {code}", _now_iso())

        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from URLhaus", _now_iso())

        q_status = str(data.get("query_status", "")).lower()
        if q_status == "ok":
            threat = str(data.get("threat") or "malware_distribution")
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                95,
                f"Listed on abuse.ch URLhaus ({threat}; url_status={data.get('url_status', 'unknown')})",
                _now_iso(),
                threat_type=threat,
            )
        elif q_status == "no_results":
            res = ProviderResult(self.name, "NO_MATCH", 60, "Not listed in URLhaus malware database", _now_iso())
        else:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"URLhaus status: {q_status or 'unknown'}", _now_iso())
        _INTEL_CACHE.put(cache_key, res)
        return res


class PhishTankProvider:
    name = "phishtank"

    def __init__(
        self,
        api_key: str | None = None,
        user_agent: str | None = None,
        transport: HttpTransport = default_http_transport,
    ) -> None:
        raw_key = api_key if api_key is not None else os.environ.get("PHISHTANK_API_KEY", "")
        self._key = "" if _is_placeholder_key(raw_key) else raw_key.strip()
        self._ua = (user_agent or os.environ.get("PHISHTANK_USER_AGENT") or "phishtank/guardurl").strip()
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if not self._key:
            return ProviderResult(
                self.name, "NOT_CONFIGURED", 0, "PHISHTANK_API_KEY not configured", _now_iso()
            )
        cache_key = f"{self.name}:{url}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached
        form = urllib.parse.urlencode({"url": url, "format": "json", "app_key": self._key}).encode("utf-8")
        try:
            code, raw = _call_with_retry(
                self._transport,
                "POST",
                "https://checkurl.phishtank.com/checkurl/",
                {"User-Agent": self._ua, "Content-Type": "application/x-www-form-urlencoded"},
                form,
            )
        except OSError as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"PhishTank unreachable ({exc})", _now_iso())

        if code in {401, 403}:
            return ProviderResult(self.name, "AUTH_FAILED", 0, "PhishTank authentication failed", _now_iso())
        if code in {429, 509}:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "PhishTank rate limit exceeded", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"PhishTank HTTP {code}", _now_iso())

        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from PhishTank", _now_iso())

        results = data.get("results") or {}
        if results.get("in_database") and results.get("valid"):
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                95,
                f"Verified active phishing entry in PhishTank (phish_id={results.get('phish_id', 'unknown')})",
                _now_iso(),
                threat_type="phishing",
            )
        elif results.get("in_database") and results.get("valid") is False:
            res = ProviderResult(self.name, "NO_MATCH", 60, "Older PhishTank report marked invalid/inactive", _now_iso())
        else:
            res = ProviderResult(self.name, "NO_MATCH", 60, "No active match in PhishTank", _now_iso())
        _INTEL_CACHE.put(cache_key, res)
        return res


class GoogleSafeBrowsingProvider:
    name = "google_safe_browsing"

    def __init__(self, api_key: str | None = None, transport: HttpTransport = default_http_transport) -> None:
        raw_key = api_key if api_key is not None else os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
        self._key = "" if _is_placeholder_key(raw_key) else raw_key.strip()
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if not self._key:
            return ProviderResult(
                self.name, "NOT_CONFIGURED", 0, "GOOGLE_SAFE_BROWSING_API_KEY not configured", _now_iso()
            )
        cache_key = f"{self.name}:{url}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached
        payload = json.dumps(
            {
                "client": {"clientId": "guardurl", "clientVersion": "1.0.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
        ).encode("utf-8")
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(self._key)}"
        try:
            code, raw = _call_with_retry(
                self._transport,
                "POST",
                endpoint,
                {"Content-Type": "application/json"},
                payload,
            )
        except OSError as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"Google Safe Browsing unreachable ({exc})", _now_iso())

        if code in {401, 403}:
            return ProviderResult(self.name, "AUTH_FAILED", 0, "Google Safe Browsing auth failed", _now_iso())
        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "Google Safe Browsing quota exceeded", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"Google Safe Browsing HTTP {code}", _now_iso())

        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from Google Safe Browsing", _now_iso())

        matches = data.get("matches") or []
        if matches:
            threat = str(matches[0].get("threatType") or "SOCIAL_ENGINEERING")
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                96,
                f"Flagged by Google Safe Browsing ({threat})",
                _now_iso(),
                threat_type=threat.lower(),
            )
        else:
            res = ProviderResult(self.name, "NO_MATCH", 75, "No threat match in Google Safe Browsing", _now_iso())
        _INTEL_CACHE.put(cache_key, res)
        return res


class VirusTotalProvider:
    name = "virustotal"

    def __init__(self, api_key: str | None = None, transport: HttpTransport = default_http_transport) -> None:
        raw_key = api_key if api_key is not None else os.environ.get("VIRUSTOTAL_API_KEY", "")
        self._key = "" if _is_placeholder_key(raw_key) else raw_key.strip()
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if not self._key:
            return ProviderResult(
                self.name, "NOT_CONFIGURED", 0, "VIRUSTOTAL_API_KEY not configured", _now_iso()
            )
        cache_key = f"{self.name}:{url}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                endpoint,
                {"x-apikey": self._key, "Accept": "application/json"},
                None,
            )
        except OSError as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"VirusTotal unreachable ({exc})", _now_iso())

        if code in {401, 403}:
            return ProviderResult(self.name, "AUTH_FAILED", 0, "VirusTotal authentication failed", _now_iso())
        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "VirusTotal rate limit exceeded", _now_iso())
        if code == 404:
            res = ProviderResult(self.name, "NO_MATCH", 55, "URL not previously indexed on VirusTotal", _now_iso())
            _INTEL_CACHE.put(cache_key, res)
            return res
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"VirusTotal HTTP {code}", _now_iso())

        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from VirusTotal", _now_iso())

        stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        if malicious >= 2:
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                min(98, 82 + malicious * 2),
                f"{malicious} security vendors on VirusTotal flagged this URL ({suspicious} suspicious)",
                _now_iso(),
                threat_type="multi_engine_detection",
            )
        elif malicious == 1 or suspicious >= 2:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                65,
                f"Low-consensus VirusTotal signals ({malicious} malicious, {suspicious} suspicious, {harmless} harmless)",
                _now_iso(),
                threat_type="single_vendor_warning",
                metadata={"malicious": malicious, "suspicious": suspicious},
            )
        else:
            res = ProviderResult(
                self.name,
                "CONFIRMED_CLEAN",
                78,
                f"0 detections across VirusTotal engines ({harmless} harmless)",
                _now_iso(),
            )
        _INTEL_CACHE.put(cache_key, res)
        return res


class OpenPhishLocalProvider:
    """OpenPhish community phishing feed with automatic 6h live refresh + local snapshot fallback."""

    name = "openphish"
    FEED_URL = "https://openphish.com/feed.txt"
    _FEED_LOCK = threading.Lock()
    _CACHED_ENTRIES: tuple[float, frozenset[str]] | None = None

    def __init__(
        self,
        feed_path: Path | None = None,
        transport: HttpTransport = default_http_transport,
    ) -> None:
        self._path = feed_path or (_ROOT_DIR / "ml" / "data" / "raw" / "openphish_feed.txt")
        self._transport = transport

    _REFRESH_INFLIGHT = False

    def _refresh_live_sync(self, *, timeout_sec: float = 12.0) -> frozenset[str] | None:
        try:
            code, raw = self._transport(
                "GET",
                self.FEED_URL,
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "text/plain"},
                None,
                timeout_sec,
            )
            if code == 200 and raw:
                parsed = frozenset(
                    line.strip().rstrip("/").lower()
                    for line in raw.decode("utf-8", errors="ignore").splitlines()
                    if line.strip() and line.strip().startswith(("http://", "https://"))
                )
                if parsed:
                    with OpenPhishLocalProvider._FEED_LOCK:
                        OpenPhishLocalProvider._CACHED_ENTRIES = (time.monotonic(), parsed)
                    try:
                        self._path.parent.mkdir(parents=True, exist_ok=True)
                        self._path.write_text(raw.decode("utf-8", errors="ignore"), encoding="utf-8")
                    except OSError:
                        pass
                    return parsed
        except (TimeoutError, OSError, urllib.error.URLError):
            pass
        return None

    def _trigger_background_refresh(self) -> None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return
        with OpenPhishLocalProvider._FEED_LOCK:
            if OpenPhishLocalProvider._REFRESH_INFLIGHT:
                return
            OpenPhishLocalProvider._REFRESH_INFLIGHT = True

        def _worker() -> None:
            try:
                self._refresh_live_sync(timeout_sec=12.0)
            finally:
                with OpenPhishLocalProvider._FEED_LOCK:
                    OpenPhishLocalProvider._REFRESH_INFLIGHT = False

        threading.Thread(target=_worker, daemon=True, name="guardurl-openphish-sync").start()

    def _load_live_entries(self) -> frozenset[str] | None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return None
        if self._transport is not default_http_transport:
            return self._refresh_live_sync(timeout_sec=_TIMEOUT_SEC)
        now = time.monotonic()
        with OpenPhishLocalProvider._FEED_LOCK:
            cached = OpenPhishLocalProvider._CACHED_ENTRIES
            if cached and (now - cached[0]) < 21_600.0:
                return cached[1]
        # Serve immediately from local synced feed snapshot if available while refreshing live feed asynchronously
        self._trigger_background_refresh()
        if self._path.exists():
            try:
                parsed = frozenset(
                    line.strip().rstrip("/").lower()
                    for line in self._path.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if line.strip() and line.strip().startswith(("http://", "https://"))
                )
                if parsed:
                    with OpenPhishLocalProvider._FEED_LOCK:
                        OpenPhishLocalProvider._CACHED_ENTRIES = (time.monotonic() - 21_000.0, parsed)
                    return parsed
            except OSError:
                pass
        return None

    def query(self, url: str) -> ProviderResult:
        norm = url.strip().rstrip("/").lower()
        live_entries = self._load_live_entries()
        if live_entries is not None:
            if norm in live_entries:
                return ProviderResult(
                    self.name,
                    "CONFIRMED_MALICIOUS",
                    92,
                    "Exact match found in live OpenPhish community feed",
                    _now_iso(),
                    freshness_seconds=0,
                    threat_type="phishing",
                )
            return ProviderResult(
                self.name,
                "NO_MATCH",
                70,
                f"Checked OpenPhish community feed ({len(live_entries)} URLs) — no match",
                _now_iso(),
                freshness_seconds=0,
            )

        if not self._path.exists():
            return ProviderResult(
                self.name, "UNAVAILABLE", 0, "OpenPhish feed unreachable and no local snapshot found", _now_iso()
            )
        age_sec = int(max(0.0, time.time() - self._path.stat().st_mtime))
        try:
            entries = {
                line.strip().rstrip("/").lower()
                for line in self._path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            }
        except OSError:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Unable to read OpenPhish snapshot", _now_iso())

        if norm in entries:
            return ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                90,
                "Exact match found in local OpenPhish phishing snapshot",
                _now_iso(),
                freshness_seconds=age_sec,
                threat_type="phishing",
            )
        status: ProviderStatus = "STALE" if age_sec > 7 * 86_400 else "NO_MATCH"
        return ProviderResult(
            self.name,
            status,
            55,
            "Not present in local OpenPhish snapshot",
            _now_iso(),
            freshness_seconds=age_sec,
        )


class CertTransparencyProvider:
    """Public Certificate Transparency lookup racing crt.sh and CertSpotter concurrently."""

    name = "cert_transparency"

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    @staticmethod
    def _parse_ct_rows(raw: bytes) -> list[Any] | None:
        try:
            rows = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            return None
        return rows if isinstance(rows, list) else None

    def _query_endpoint(self, ct_source: str, endpoint_url: str) -> tuple[str, list[Any] | None, str]:
        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                endpoint_url,
                {"User-Agent": "GuardURL-CT/1.0", "Accept": "application/json"},
                None,
                retries=0,
            )
            if code == 200:
                parsed = self._parse_ct_rows(raw)
                if parsed is not None:
                    return ct_source, parsed, ""
                return ct_source, None, f"Invalid JSON from {ct_source}"
            if code == 429:
                return ct_source, None, f"{ct_source} rate limited"
            return ct_source, None, f"{ct_source} HTTP {code}"
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return ct_source, None, f"{ct_source} error: {exc.__class__.__name__}"

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_CT", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "Certificate Transparency lookup disabled", _now_iso())
        host, root_host = _extract_host_and_root(url)
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid hostname for CT lookup", _now_iso())

        cache_key = f"{self.name}:{root_host}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached

        rows: list[Any] | None = None
        ct_source = "crt.sh"
        last_err = "CT providers unavailable"

        pool = ThreadPoolExecutor(max_workers=2)
        futs = [
            pool.submit(
                self._query_endpoint,
                "crt.sh",
                f"https://crt.sh/?q={urllib.parse.quote(root_host)}&output=json",
            ),
            pool.submit(
                self._query_endpoint,
                "certspotter",
                f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(root_host)}&expand=dns_names",
            ),
        ]
        try:
            pending = set(futs)
            deadline = time.monotonic() + (_TIMEOUT_SEC + 0.3)
            while pending:
                rem = max(0.05, deadline - time.monotonic())
                done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
                if not done:
                    break
                for f in done:
                    src, parsed, err = f.result()
                    if parsed is not None:
                        rows = parsed
                        ct_source = src
                        pending = set()
                        break
                    if err:
                        last_err = err
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        if rows is None:
            status_out: ProviderStatus = "RATE_LIMITED" if "rate limited" in last_err else "UNAVAILABLE"
            return ProviderResult(self.name, status_out, 0, last_err, _now_iso())

        if rows:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                72,
                f"Observed {len(rows)} Certificate Transparency log entry/entries for {root_host} ({ct_source})",
                _now_iso(),
                metadata={"cert_entries": len(rows), "ct_source": ct_source},
            )
        else:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                55,
                f"No Certificate Transparency entries indexed for {root_host} ({ct_source})",
                _now_iso(),
                metadata={"cert_entries": 0, "ct_source": ct_source},
            )
        _INTEL_CACHE.put(cache_key, res)
        return res


class UrlhausPublicFeedProvider:
    """abuse.ch URLhaus public online malware feed (zero API key required, 1h TTL cache)."""

    name = "urlhaus_public"
    FEED_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
    _FEED_LOCK = threading.Lock()
    _CACHED_ENTRIES: tuple[float, frozenset[str]] | None = None

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def _load_entries(self) -> frozenset[str] | None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return None
        use_shared_cache = self._transport is default_http_transport
        now = time.monotonic()
        if use_shared_cache:
            with UrlhausPublicFeedProvider._FEED_LOCK:
                cached = UrlhausPublicFeedProvider._CACHED_ENTRIES
                if cached and (now - cached[0]) < 3600.0:
                    return cached[1]
        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                self.FEED_URL,
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "text/plain"},
                None,
                retries=0,
            )
            if code == 200 and raw:
                parsed = frozenset(
                    line.strip().rstrip("/").lower()
                    for line in raw.decode("utf-8", errors="ignore").splitlines()
                    if line.strip() and not line.startswith("#") and line.strip().startswith(("http://", "https://"))
                )
                if parsed:
                    if use_shared_cache:
                        with UrlhausPublicFeedProvider._FEED_LOCK:
                            UrlhausPublicFeedProvider._CACHED_ENTRIES = (time.monotonic(), parsed)
                    return parsed
        except (TimeoutError, OSError, urllib.error.URLError):
            pass
        return None

    def query(self, url: str) -> ProviderResult:
        entries = self._load_entries()
        if entries is None:
            return ProviderResult(
                self.name, "UNAVAILABLE", 0, "URLhaus public online feed unreachable", _now_iso()
            )
        norm = url.strip().rstrip("/").lower()
        if norm in entries:
            return ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                94,
                "Exact match found in live abuse.ch URLhaus active malware feed",
                _now_iso(),
                freshness_seconds=0,
                threat_type="malware_download",
            )
        return ProviderResult(
            self.name,
            "NO_MATCH",
            72,
            f"Checked {len(entries)} active URLhaus malware URLs — no match",
            _now_iso(),
            freshness_seconds=0,
        )


def _extract_host_and_root(url: str) -> tuple[str, str]:
    host = (urllib.parse.urlsplit(url if "://" in url else f"https://{url}").hostname or "").lower().strip(".")
    labels = [p for p in host.split(".") if p]
    root = ".".join(labels[-2:]) if len(labels) >= 2 else host
    if len(labels) >= 3 and labels[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(labels[-1]) == 2:
        root = ".".join(labels[-3:])
    return host, root


class SpamhausDblProvider:
    """Spamhaus Domain Block List (DBL) real-time DNSBL query (zero API key required)."""

    name = "spamhaus_dbl"

    def __init__(self, resolver: Callable[[str], list[str]] | None = None) -> None:
        self._resolver = resolver or (lambda q: socket.gethostbyname_ex(q)[2])

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "Spamhaus DBL disabled", _now_iso())
        host, root = _extract_host_and_root(url)
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid domain for DBL lookup", _now_iso())
        if all(part.isdigit() for part in host.split(".")) or ":" in host:
            return ProviderResult(self.name, "NO_MATCH", 60, "Domain DBL skipped for raw IP literal", _now_iso())

        cache_key = f"{self.name}:{root}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached

        try:
            answers = self._resolver(f"{root}.dbl.spamhaus.org")
        except socket.gaierror:
            res = ProviderResult(self.name, "NO_MATCH", 76, f"Not listed on Spamhaus DBL ({root})", _now_iso())
            _INTEL_CACHE.put(cache_key, res)
            return res
        except OSError as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"Spamhaus DBL error ({exc})", _now_iso())

        # Spamhaus 127.255.255.* codes indicate public resolver rate limiting, NOT domain listings
        if any(str(ip).startswith("127.255.255.") for ip in answers):
            return ProviderResult(
                self.name,
                "RATE_LIMITED",
                0,
                "Spamhaus DBL queried from shared public resolver (rate limited)",
                _now_iso(),
            )
        listed_ips = [str(ip) for ip in answers if str(ip).startswith("127.0.1.")]
        if listed_ips:
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                94,
                f"Domain {root} actively listed on Spamhaus DBL ({', '.join(listed_ips)})",
                _now_iso(),
                threat_type="phishing_or_malware_domain",
            )
            _INTEL_CACHE.put(cache_key, res)
            return res
        return ProviderResult(self.name, "NO_MATCH", 70, f"No active threat return from Spamhaus DBL ({root})", _now_iso())


class UrlScanPublicProvider:
    """URLScan.io public community scan-history lookup (zero API key required)."""

    name = "urlscan_public"

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "URLScan public search disabled", _now_iso())
        host, root = _extract_host_and_root(url)
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid hostname for URLScan lookup", _now_iso())

        cache_key = f"{self.name}:{root}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached

        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(root)}&size=5",
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "application/json"},
                None,
                retries=0,
            )
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"URLScan unreachable ({exc})", _now_iso())

        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "URLScan public search rate limited", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"URLScan HTTP {code}", _now_iso())

        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from URLScan", _now_iso())

        results = payload.get("results") or []
        total = int(payload.get("total") or len(results))
        malicious_hits = 0
        for item in results:
            if not isinstance(item, dict):
                continue
            task_dom = str((item.get("task") or {}).get("domain") or "").lower().strip(".")
            if task_dom and task_dom != root and not task_dom.endswith(f".{root}"):
                continue
            overall = ((item.get("verdicts") or {}).get("overall") or {}) if isinstance(item.get("verdicts"), dict) else {}
            if overall.get("malicious") is True:
                malicious_hits += 1

        if malicious_hits >= 2:
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                88,
                f"URLScan.io community verdicts flagged {root} as malicious across {malicious_hits} recent scans",
                _now_iso(),
                threat_type="urlscan_malicious",
            )
        else:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                72,
                f"Checked URLScan.io public history ({total} indexed scans) — no consensus malicious verdict",
                _now_iso(),
                metadata={"total_scans": total},
            )
        _INTEL_CACHE.put(cache_key, res)
        return res


class AlienVaultOtxProvider:
    """AlienVault OTX open domain intelligence lookup (whitelist-aware, zero API key)."""

    name = "otx_alienvault"
    _MALICIOUS_KEYWORDS = ("phish", "malware", "ransomware", "trojan", "botnet", "c2", "stealer", "credential")

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "AlienVault OTX lookup disabled", _now_iso())
        host, root = _extract_host_and_root(url)
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid hostname for OTX lookup", _now_iso())

        cache_key = f"{self.name}:{root}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached

        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(root)}/general",
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "application/json"},
                None,
                retries=0,
            )
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"AlienVault OTX unreachable ({exc})", _now_iso())

        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "AlienVault OTX rate limited", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"AlienVault OTX HTTP {code}", _now_iso())

        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from AlienVault OTX", _now_iso())

        validations = data.get("validation") or []
        is_whitelisted = any(
            any(tok in str(v.get(k) or "").lower() for tok in ("whitelist", "majestic", "umbrella", "akamai"))
            for v in validations
            if isinstance(v, dict)
            for k in ("source", "name", "message")
        )
        pulse_info = data.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count") or 0)

        if is_whitelisted:
            res = ProviderResult(
                self.name,
                "CONFIRMED_CLEAN",
                80,
                f"AlienVault OTX: whitelisted domain ({pulse_count} informational pulses)",
                _now_iso(),
            )
        else:
            pulses = pulse_info.get("pulses") or []
            mal_pulses = sum(
                1
                for p in pulses[:25]
                if isinstance(p, dict)
                and any(
                    kw in f"{p.get('name', '')} {' '.join(str(t) for t in (p.get('tags') or []))}".lower()
                    for kw in self._MALICIOUS_KEYWORDS
                )
            )
            if pulse_count >= 3 and mal_pulses >= 2:
                res = ProviderResult(
                    self.name,
                    "CONFIRMED_MALICIOUS",
                    86,
                    f"AlienVault OTX reports {mal_pulses} active phishing/malware pulses for {root}",
                    _now_iso(),
                    threat_type="otx_threat_pulse",
                )
            else:
                res = ProviderResult(
                    self.name,
                    "NO_MATCH",
                    68,
                    f"Checked AlienVault OTX ({pulse_count} pulses) — no unwhitelisted threat consensus",
                    _now_iso(),
                    metadata={"pulse_count": pulse_count},
                )
        _INTEL_CACHE.put(cache_key, res)
        return res


class PhishStatsProvider:
    """PhishStats live phishing URL exact-match lookup (zero API key required)."""

    name = "phishstats"

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "PhishStats lookup disabled", _now_iso())
        clean_url = url.strip().rstrip("/")
        if not clean_url.startswith(("http://", "https://")):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid URL for PhishStats lookup", _now_iso())

        cache_key = f"{self.name}:{clean_url.lower()}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached

        where_q = urllib.parse.quote(f"(url,eq,{clean_url})", safe="(),")
        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                f"https://api.phishstats.info/api/phishing?_where={where_q}",
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "application/json"},
                None,
                retries=0,
            )
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"PhishStats unreachable ({exc})", _now_iso())

        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "PhishStats rate limited", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"PhishStats HTTP {code}", _now_iso())

        try:
            rows = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from PhishStats", _now_iso())

        high_hits = [
            r for r in (rows if isinstance(rows, list) else [])
            if isinstance(r, dict) and float(r.get("score") or 0.0) >= 4.0
        ]
        if high_hits:
            top_score = max(float(r.get("score") or 0.0) for r in high_hits)
            res = ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                88,
                f"Exact URL reported in PhishStats live feed (score={top_score:.1f})",
                _now_iso(),
                threat_type="phishing",
            )
        else:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                70,
                "Exact URL not listed in PhishStats live database",
                _now_iso(),
            )
        _INTEL_CACHE.put(cache_key, res)
        return res


class PhishingDatabaseProvider:
    """mitchellkrogza/Phishing.Database active domain blocklist (0 API key, async refresh + RAM lookup)."""

    name = "phishing_db"
    FEED_URL = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"
    _LOCK = threading.Lock()
    _DOMAINS: tuple[float, frozenset[str]] | None = None
    _REFRESH_INFLIGHT = False

    def __init__(
        self,
        feed_path: Path | None = None,
        transport: HttpTransport = default_http_transport,
    ) -> None:
        self._path = feed_path or (_ROOT_DIR / "ml" / "data" / "raw" / "phishing_domains_active.txt")
        self._transport = transport

    @staticmethod
    def _parse_domains(raw_text: str) -> frozenset[str]:
        return frozenset(
            line.strip().lower().lstrip(".")
            for line in raw_text.splitlines()
            if line.strip() and not line.startswith("#") and "." in line
        )

    def _refresh_sync(self, *, timeout_sec: float = 12.0) -> frozenset[str] | None:
        try:
            req = urllib.request.Request(
                self.FEED_URL,
                headers={"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "text/plain"},
                method="GET",
            )
            if self._transport is default_http_transport:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    if int(resp.status) == 200:
                        raw_bytes = resp.read(20_000_000)
                        text = raw_bytes.decode("utf-8", errors="ignore")
                    else:
                        return None
            else:
                code, raw_bytes = self._transport("GET", self.FEED_URL, {"User-Agent": "GuardURL-ThreatIntel/1.0"}, None, timeout_sec)
                if code != 200 or not raw_bytes:
                    return None
                text = raw_bytes.decode("utf-8", errors="ignore")

            parsed = self._parse_domains(text)
            if parsed:
                with PhishingDatabaseProvider._LOCK:
                    PhishingDatabaseProvider._DOMAINS = (time.monotonic(), parsed)
                try:
                    self._path.parent.mkdir(parents=True, exist_ok=True)
                    self._path.write_text(text, encoding="utf-8")
                except OSError:
                    pass
                return parsed
        except (TimeoutError, OSError, urllib.error.URLError):
            pass
        return None

    def trigger_background_refresh(self) -> None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return
        with PhishingDatabaseProvider._LOCK:
            if PhishingDatabaseProvider._REFRESH_INFLIGHT:
                return
            PhishingDatabaseProvider._REFRESH_INFLIGHT = True

        def _worker() -> None:
            try:
                self._refresh_sync(timeout_sec=12.0)
            finally:
                with PhishingDatabaseProvider._LOCK:
                    PhishingDatabaseProvider._REFRESH_INFLIGHT = False

        threading.Thread(target=_worker, daemon=True, name="guardurl-phishdb-sync").start()

    def _load_domains(self) -> frozenset[str] | None:
        if self._transport is not default_http_transport:
            return self._refresh_sync(timeout_sec=_TIMEOUT_SEC)
        now = time.monotonic()
        with PhishingDatabaseProvider._LOCK:
            cached = PhishingDatabaseProvider._DOMAINS
            if cached and (now - cached[0]) < 21_600.0:
                return cached[1]
        self.trigger_background_refresh()
        if self._path.exists():
            try:
                parsed = self._parse_domains(self._path.read_text(encoding="utf-8", errors="ignore"))
                if parsed:
                    with PhishingDatabaseProvider._LOCK:
                        PhishingDatabaseProvider._DOMAINS = (time.monotonic() - 20_000.0, parsed)
                    return parsed
            except OSError:
                pass
        return None

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "Phishing.Database disabled", _now_iso())
        host, _ = _extract_host_and_root(url)
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid host for Phishing.Database lookup", _now_iso())
        entries = self._load_domains()
        if entries is None:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Phishing.Database snapshot syncing in background", _now_iso())
        if host in entries:
            return ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                90,
                f"Host {host} actively listed in Phishing.Database verified feed",
                _now_iso(),
                threat_type="phishing",
            )
        return ProviderResult(
            self.name,
            "NO_MATCH",
            72,
            f"Checked {len(entries):,} active Phishing.Database domains — no match",
            _now_iso(),
        )


class FeodoTrackerProvider:
    """abuse.ch Feodo Tracker live botnet C2 IP blocklist (zero API key, async refresh)."""

    name = "abuse_ch_feodo"
    FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    _LOCK = threading.Lock()
    _IPS: tuple[float, frozenset[str]] | None = None
    _REFRESH_INFLIGHT = False

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def _refresh_sync(self, *, timeout_sec: float = 14.0) -> frozenset[str] | None:
        try:
            code, raw = self._transport(
                "GET",
                self.FEED_URL,
                {"User-Agent": "GuardURL-ThreatIntel/1.0", "Accept": "text/plain"},
                None,
                timeout_sec,
            )
            if code == 200 and raw:
                ips = frozenset(
                    line.strip()
                    for line in raw.decode("utf-8", errors="ignore").splitlines()
                    if line.strip() and not line.startswith("#")
                )
                if ips:
                    with FeodoTrackerProvider._LOCK:
                        FeodoTrackerProvider._IPS = (time.monotonic(), ips)
                    return ips
        except (TimeoutError, OSError, urllib.error.URLError):
            pass
        return None

    def trigger_background_refresh(self) -> None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return
        with FeodoTrackerProvider._LOCK:
            if FeodoTrackerProvider._REFRESH_INFLIGHT:
                return
            FeodoTrackerProvider._REFRESH_INFLIGHT = True

        def _worker() -> None:
            try:
                self._refresh_sync(timeout_sec=14.0)
            finally:
                with FeodoTrackerProvider._LOCK:
                    FeodoTrackerProvider._REFRESH_INFLIGHT = False

        threading.Thread(target=_worker, daemon=True, name="guardurl-feodo-sync").start()

    def check_ips(self, ips: list[str]) -> ProviderResult | None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false" or not ips:
            return None
        with FeodoTrackerProvider._LOCK:
            cached = FeodoTrackerProvider._IPS
            ip_set = cached[1] if cached else None
        if ip_set is None:
            self.trigger_background_refresh()
            return None
        matched = [ip for ip in ips if ip in ip_set]
        if matched:
            return ProviderResult(
                self.name,
                "CONFIRMED_MALICIOUS",
                96,
                f"Resolved IP {matched[0]} is an active abuse.ch Feodo Tracker botnet C2 server",
                _now_iso(),
                threat_type="botnet_c2",
            )
        return ProviderResult(
            self.name,
            "NO_MATCH",
            74,
            f"Checked {len(ip_set)} active abuse.ch Feodo C2 IPs — no match",
            _now_iso(),
        )


def warm_threat_feeds() -> None:
    """Kick off non-blocking startup warmers for community threat-intel feeds and keep-alive DoH."""
    OpenPhishLocalProvider()._load_live_entries()
    PhishingDatabaseProvider().trigger_background_refresh()
    FeodoTrackerProvider().trigger_background_refresh()
    try:
        from .ssrf import warm_dns_pool

        threading.Thread(target=warm_dns_pool, daemon=True, name="guardurl-doh-warmer").start()
    except Exception:
        pass


def query_threat_intelligence(
    url: str,
    *,
    providers: list[Any] | None = None,
    budget_seconds: float | None = None,
) -> dict[str, Any]:
    """Query active threat-intel providers in parallel and return normalized findings & availability."""
    has_urlhaus_key = not _is_placeholder_key(os.environ.get("URLHAUS_AUTH_KEY", ""))
    has_phishtank_key = not _is_placeholder_key(os.environ.get("PHISHTANK_API_KEY", ""))
    has_gsb_key = not _is_placeholder_key(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", ""))
    has_vt_key = not _is_placeholder_key(os.environ.get("VIRUSTOTAL_API_KEY", ""))

    optional_unconfigured: list[str] = []
    default_list: list[Any] = [
        OpenPhishLocalProvider(),
        PhishingDatabaseProvider(),
        SpamhausDblProvider(),
        CertTransparencyProvider(),
        AlienVaultOtxProvider(),
        PhishStatsProvider(),
    ]
    if os.environ.get("GUARDURL_ENABLE_URLSCAN", "false").strip().lower() == "true":
        default_list.append(UrlScanPublicProvider())
    if providers is None:
        if has_urlhaus_key:
            default_list.append(UrlhausProvider())
        else:
            optional_unconfigured.append("urlhaus")
        if has_phishtank_key:
            default_list.append(PhishTankProvider())
        else:
            optional_unconfigured.append("phishtank")
        if has_gsb_key:
            default_list.append(GoogleSafeBrowsingProvider())
        else:
            optional_unconfigured.append("google_safe_browsing")
        if has_vt_key:
            default_list.append(VirusTotalProvider())
        else:
            optional_unconfigured.append("virustotal")

    active_providers = providers if providers is not None else default_list

    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    checked: list[str] = []
    unavailable: list[str] = []
    provider_results: list[ProviderResult] = []

    if len(active_providers) > 1:
        pool = ThreadPoolExecutor(max_workers=min(8, len(active_providers)))
        fut_map = [(p, pool.submit(p.query, url)) for p in active_providers]
        try:
            done_set, _ = wait([f for _, f in fut_map], timeout=budget_seconds)
            for p, fut in fut_map:
                if fut in done_set:
                    try:
                        provider_results.append(fut.result())
                    except Exception as exc:
                        provider_results.append(
                            ProviderResult(getattr(p, "name", "unknown"), "UNAVAILABLE", 0, f"provider error ({exc})", _now_iso())
                        )
                else:
                    provider_results.append(
                        ProviderResult(getattr(p, "name", "unknown"), "UNAVAILABLE", 0, "exceeded fast scan budget (finishing in background)", _now_iso())
                    )
        finally:
            pool.shutdown(wait=budget_seconds is None, cancel_futures=budget_seconds is not None)
    else:
        provider_results = [p.query(url) for p in active_providers]

    for res in provider_results:
        results.append(res.as_dict())
        if res.status in {"CONFIRMED_MALICIOUS", "CONFIRMED_CLEAN", "NO_MATCH"}:
            checked.append(res.provider)
        else:
            unavailable.append(f"{res.provider} ({res.status.lower()})")

        if res.status == "CONFIRMED_MALICIOUS":
            findings.append(
                {
                    "id": f"{res.provider}_listed",
                    "signal_id": f"{res.provider}_listed",
                    "category": "malware" if res.provider == "urlhaus" else "threat_intel",
                    "severity": "critical",
                    "title": f"Confirmed malicious on {res.provider}",
                    "detail": res.evidence,
                    "evidence": res.evidence,
                    "source": res.provider,
                    "confidence": res.confidence,
                    "timestamp": res.timestamp,
                    "freshness_seconds": res.freshness_seconds,
                    "verified": True,
                }
            )

    return {
        "providers": results,
        "providers_checked": checked,
        "providers_unavailable": unavailable,
        "optional_unconfigured": optional_unconfigured,
        "confirmed_malicious": any(r["status"] == "CONFIRMED_MALICIOUS" for r in results),
        "findings": findings,
        "checked_at": _now_iso(),
    }
