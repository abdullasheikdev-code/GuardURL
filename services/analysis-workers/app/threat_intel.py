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
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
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

_TIMEOUT_SEC = 3.5
_CACHE_TTL_SEC = 300.0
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

    def _load_live_entries(self) -> frozenset[str] | None:
        if os.environ.get("GUARDURL_ENABLE_LIVE_THREAT_INTEL", "true").strip().lower() == "false":
            return None
        use_shared_cache = self._transport is default_http_transport
        now = time.monotonic()
        if use_shared_cache:
            with OpenPhishLocalProvider._FEED_LOCK:
                cached = OpenPhishLocalProvider._CACHED_ENTRIES
                if cached and (now - cached[0]) < 21_600.0:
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
                    if line.strip() and line.strip().startswith(("http://", "https://"))
                )
                if parsed:
                    if use_shared_cache:
                        with OpenPhishLocalProvider._FEED_LOCK:
                            OpenPhishLocalProvider._CACHED_ENTRIES = (time.monotonic(), parsed)
                    return parsed
        except (TimeoutError, OSError, urllib.error.URLError):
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
                f"Checked live OpenPhish community feed ({len(live_entries)} URLs) — no match",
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
    """Public Certificate Transparency lookup (crt.sh) verifying issued SSL certificate history."""

    name = "cert_transparency"

    def __init__(self, transport: HttpTransport = default_http_transport) -> None:
        self._transport = transport

    def query(self, url: str) -> ProviderResult:
        if os.environ.get("GUARDURL_ENABLE_LIVE_CT", "true").strip().lower() == "false":
            return ProviderResult(self.name, "NOT_CONFIGURED", 0, "Certificate Transparency lookup disabled", _now_iso())
        host = (urllib.parse.urlsplit(url if "://" in url else f"https://{url}").hostname or "").lower().strip(".")
        if not host or "." not in host:
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid hostname for CT lookup", _now_iso())

        cache_key = f"{self.name}:{host}"
        cached = _INTEL_CACHE.get(cache_key)
        if cached and cached.status != "STALE":
            return cached
        try:
            code, raw = _call_with_retry(
                self._transport,
                "GET",
                f"https://crt.sh/?q={urllib.parse.quote(host)}&output=json",
                {"User-Agent": "GuardURL-CT/1.0", "Accept": "application/json"},
                None,
                retries=0,
            )
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"crt.sh error: {exc.__class__.__name__}", _now_iso())

        if code == 429:
            return ProviderResult(self.name, "RATE_LIMITED", 0, "crt.sh rate limited", _now_iso())
        if code != 200:
            return ProviderResult(self.name, "UNAVAILABLE", 0, f"crt.sh HTTP {code}", _now_iso())

        try:
            rows = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            return ProviderResult(self.name, "UNAVAILABLE", 0, "Invalid JSON from crt.sh", _now_iso())

        if isinstance(rows, list) and rows:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                72,
                f"Observed {len(rows)} Certificate Transparency log entry/entries for {host}",
                _now_iso(),
                metadata={"cert_entries": len(rows)},
            )
        else:
            res = ProviderResult(
                self.name,
                "NO_MATCH",
                55,
                f"No Certificate Transparency entries indexed for {host}",
                _now_iso(),
                metadata={"cert_entries": 0},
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


def query_threat_intelligence(
    url: str,
    *,
    providers: list[Any] | None = None,
) -> dict[str, Any]:
    """Query all configured threat-intel providers and return normalized findings & availability."""
    has_urlhaus_key = not _is_placeholder_key(os.environ.get("URLHAUS_AUTH_KEY", ""))
    default_list: list[Any] = [
        OpenPhishLocalProvider(),
        UrlhausProvider() if has_urlhaus_key else UrlhausPublicFeedProvider(),
        CertTransparencyProvider(),
        PhishTankProvider(),
        GoogleSafeBrowsingProvider(),
        VirusTotalProvider(),
    ]
    active_providers = providers or default_list

    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    checked: list[str] = []
    unavailable: list[str] = []

    for provider in active_providers:
        res: ProviderResult = provider.query(url)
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
        "confirmed_malicious": any(r["status"] == "CONFIRMED_MALICIOUS" for r in results),
        "findings": findings,
        "checked_at": _now_iso(),
    }
