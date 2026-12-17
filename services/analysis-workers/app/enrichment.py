"""Slow-path enrichment probes: DNS, TLS, RDAP/WHOIS, Redirects, and Threat Intel (Parts 5-8).

Every probe:
  * validates targets against the SSRF guard first (anti-DNS-rebinding pinned public TCP sockets),
  * distinguishes NXDOMAIN, timeouts, SERVFAIL, privacy-redacted RDAP, and untrusted certs explicitly,
  * reports per-check execution status in {PASSED, WARNING, DETECTED, FAILED, UNAVAILABLE, NOT_CHECKED}.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import tldextract

from .ssrf import (
    Resolver,
    UnsafeTargetError,
    assert_public_host,
    connect_pinned_public,
    default_resolver,
)
from .threat_intel import HttpTransport, default_http_transport, query_threat_intelligence

PROBE_TIMEOUT_SECONDS = 4.0
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

WhoisClient = Callable[[str, str], str]  # (server, query) -> raw text
DnsRecordResolver = Callable[[str, str], dict[str, Any]]
RedirectRequester = Callable[[str, str, int], tuple[int, dict[str, str]]]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------------------- DNS
_DNS_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_RDAP_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def _default_doh_record_lookup(domain: str, rtype: str) -> dict[str, Any]:
    """Query DNS record types via DoH (enabled by default unless GUARDURL_ENABLE_DOH=false)."""
    if os.environ.get("GUARDURL_ENABLE_DOH", "true").strip().lower() == "false":
        return {"status": "NOT_CHECKED", "records": []}
    endpoints = (
        f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(rtype)}",
        f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(rtype)}",
    )
    payload: dict[str, Any] | None = None
    for endpoint in endpoints:
        req = urllib.request.Request(
            endpoint,
            headers={"Accept": "application/dns-json", "User-Agent": "GuardURL-DNS/1.0"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                payload = json.loads(resp.read(64_000).decode("utf-8"))
            break
        except (TimeoutError, OSError, ValueError):
            continue
    if payload is None:
        return {"status": "UNAVAILABLE", "records": []}
    rcode = int(payload.get("Status", -1))
    if rcode == 3:
        return {"status": "NXDOMAIN", "records": []}
    if rcode != 0:
        return {"status": "SERVFAIL", "records": [], "rcode": rcode}
    answers = [str(ans.get("data", "")).strip() for ans in (payload.get("Answer") or []) if ans.get("data")]
    return {"status": "OK", "records": answers[:12], "ad_dnssec": bool(payload.get("AD", False))}


def probe_dns(
    host: str,
    resolver: Resolver = default_resolver,
    record_resolver: DnsRecordResolver = _default_doh_record_lookup,
) -> dict[str, Any]:
    clean = host.strip().lower()
    cached = _DNS_TTL_CACHE.get(clean)
    if cached and (datetime.now(timezone.utc).timestamp() - cached[0]) < 120.0:
        return dict(cached[1])

    try:
        addresses = assert_public_host(clean, resolver)
    except UnsafeTargetError as exc:
        msg = str(exc)
        if "non-public" in msg or "internal" in msg:
            status = "blocked"
            error_kind = "NON_PUBLIC_ADDRESS"
        elif "nxdomain" in msg.lower() or "gaierror" in msg.lower():
            status = "failed"
            error_kind = "NXDOMAIN_OR_UNRESOLVED"
        elif "timeout" in msg.lower():
            status = "failed"
            error_kind = "TIMEOUT"
        else:
            status = "failed"
            error_kind = "RESOLUTION_FAILED"
        return {
            "status": status,
            "error_kind": error_kind,
            "reason": msg,
            "addresses": [],
            "records": {},
        }

    ipv4 = [a for a in addresses if ":" not in a]
    ipv6 = [a for a in addresses if ":" in a]
    extra_records: dict[str, Any] = {"A": ipv4[:8], "AAAA": ipv6[:8]}
    dnssec_validated: bool | None = None

    # Only call live network DoH when using default_resolver or when a custom record_resolver is injected.
    run_extra = (
        record_resolver is not _default_doh_record_lookup
        or resolver is default_resolver
        or os.environ.get("GUARDURL_ENABLE_DOH", "").strip().lower() == "true"
    )
    if run_extra:
        rtypes = ("MX", "NS", "TXT", "CNAME", "SOA")
        with ThreadPoolExecutor(max_workers=len(rtypes)) as pool:
            futs = {rt: pool.submit(record_resolver, clean, rt) for rt in rtypes}
            for rtype, fut in futs.items():
                try:
                    rec = fut.result(timeout=3.5)
                except Exception:
                    rec = {"status": "UNAVAILABLE", "records": []}
                if rec.get("status") == "OK":
                    extra_records[rtype] = rec.get("records", [])
                    if "ad_dnssec" in rec:
                        dnssec_validated = bool(rec["ad_dnssec"])
                elif rec.get("status") not in {"NOT_CHECKED"}:
                    extra_records[rtype] = {"status": rec.get("status")}

    txt_records = extra_records.get("TXT") if isinstance(extra_records.get("TXT"), list) else []
    ns_records = extra_records.get("NS") if isinstance(extra_records.get("NS"), list) else []
    mx_records = extra_records.get("MX") if isinstance(extra_records.get("MX"), list) else []
    has_spf = any("v=spf1" in str(t).lower() for t in txt_records)
    infra = {
        "has_ns": len(ns_records) > 0,
        "has_mx": len(mx_records) > 0,
        "has_spf": has_spf,
        "dnssec_validated": bool(dnssec_validated) if dnssec_validated is not None else False,
        "nameservers": [str(n) for n in ns_records[:4]],
    }

    out = {
        "status": "ok",
        "addresses": addresses[:8],
        "address_count": len(addresses),
        "records": extra_records,
        "dnssec_validated": dnssec_validated,
        "infrastructure": infra,
    }
    _DNS_TTL_CACHE[clean] = (datetime.now(timezone.utc).timestamp(), dict(out))
    return out


# --------------------------------------------------------------------------------------- TLS
def _parse_cert_time(value: str) -> datetime:
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _flatten_name(rdns: Any) -> dict[str, str]:
    flat: dict[str, str] = {}
    for rdn in rdns or ():
        for key, value in rdn:
            flat[key] = value
    return flat


def probe_tls(host: str, addresses: list[str], port: int = 443) -> dict[str, Any]:
    """Inspect the HTTPS certificate by pinning TCP strictly to an already-vetted public IP."""
    if not addresses:
        return {"status": "skipped", "reason": "no public address"}

    context = ssl.create_default_context()
    last_tls_failure: dict[str, Any] = {"status": "failed", "reason": "https_unreachable"}
    # Try up to 3 vetted public IPs (IPv4 preferred first) so a single slow edge POP doesn't drop HTTPS.
    candidates = sorted(addresses, key=lambda addr: (":" in addr, addr))[:3]
    for cand_ip in candidates:
        try:
            raw, pinned_ip = connect_pinned_public(
                host, port, timeout=5.0, resolver=lambda _, c=cand_ip: [c]
            )
            with raw, context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                issuer = _flatten_name(cert.get("issuer"))
                subject = _flatten_name(cert.get("subject"))
                sans = [str(val) for typ, val in (cert.get("subjectAltName") or ()) if typ == "DNS"]
                not_before = _parse_cert_time(cert["notBefore"])
                not_after = _parse_cert_time(cert["notAfter"])
                now = _now()
                days_remaining = (not_after - now).days
                cert_age_days = max((now - not_before).days, 0)
                validity_days = max((not_after - not_before).days, 0)
                proto = tls.version()
                return {
                    "status": "ok",
                    "verified": True,
                    "pinned_ip": pinned_ip,
                    "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                    "subject": subject.get("commonName"),
                    "san_domains": sans[:12],
                    "hostname_matched": True,
                    "expired": days_remaining < 0,
                    "cert_age_days": cert_age_days,
                    "days_remaining": days_remaining,
                    "validity_period_days": validity_days,
                    "protocol": proto,
                }
        except ssl.SSLCertVerificationError as exc:
            msg = str(exc.verify_message or exc)
            low = msg.lower()
            return {
                "status": "ok",
                "verified": False,
                "expired": "expired" in low,
                "hostname_mismatch": "hostname" in low or "mismatch" in low or "doesn't match" in low,
                "verify_error": msg,
            }
        except UnsafeTargetError as exc:
            return {"status": "blocked", "reason": str(exc)}
        except ssl.SSLError as exc:
            last_tls_failure = {"status": "failed", "reason": f"tls_error:{exc.__class__.__name__}"}
        except (TimeoutError, OSError):
            last_tls_failure = {"status": "failed", "reason": "https_unreachable"}
    return last_tls_failure


# -------------------------------------------------------------------------------- RDAP & WHOIS
def _raw_whois(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=PROBE_TIMEOUT_SECONDS) as sock:
        sock.settimeout(PROBE_TIMEOUT_SECONDS)
        sock.sendall(f"{query}\r\n".encode("ascii", "ignore"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data or sum(map(len, chunks)) > 200_000:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


_CREATED_RE = re.compile(
    r"^\s*(?:creation date|created|registered on|domain registration date)\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_REGISTRAR_RE = re.compile(r"^\s*registrar\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_EXPIRY_RE = re.compile(
    r"^\s*(?:registry expiry date|expiry date|registrar registration expiration date)\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_REFER_RE = re.compile(r"^\s*(?:refer|whois)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def _parse_date(text: str) -> datetime | None:
    tokens = text.strip().split()
    if not tokens:
        return None
    value = tokens[0].replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%d-%b-%Y", "%Y.%m.%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(tokens[0], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_whois(text: str) -> dict[str, Any]:
    created_match = _CREATED_RE.search(text)
    created = _parse_date(created_match.group(1)) if created_match else None
    expiry_match = _EXPIRY_RE.search(text)
    expires = _parse_date(expiry_match.group(1)) if expiry_match else None
    registrar_match = _REGISTRAR_RE.search(text)
    privacy = bool(re.search(r"privacy|redacted|whoisguard|domains by proxy|withheld", text, re.I))
    if created is None:
        return {
            "status": "unavailable",
            "reason": "registration date not published",
            "privacy_protected": privacy,
        }
    return {
        "status": "ok",
        "source": "whois_port43",
        "registrar": registrar_match.group(1).strip()[:120] if registrar_match else None,
        "created": created.date().isoformat(),
        "domain_age_days": max((_now() - created).days, 0),
        "expires": expires.date().isoformat() if expires else None,
        "privacy_protected": privacy,
    }


def registered_domain(host: str) -> str:
    parts = _EXTRACTOR(host)
    return parts.top_domain_under_public_suffix or host


def probe_rdap(domain: str, transport: HttpTransport = default_http_transport) -> dict[str, Any]:
    """Query public RDAP for structured registration dates without inventing unavailable fields."""
    if os.environ.get("GUARDURL_ENABLE_LIVE_RDAP", "true").strip().lower() == "false":
        return {"status": "unavailable", "reason": "rdap disabled"}
    cached = _RDAP_TTL_CACHE.get(domain)
    if cached and (time.monotonic() - cached[0]) < 300.0:
        return dict(cached[1])
    code = 0
    raw = b""
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            code, raw = transport(
                "GET",
                f"https://rdap.org/domain/{urllib.parse.quote(domain)}",
                {
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": "GuardURL-Inspector/1.0",
                },
                None,
                6.5,
            )
            last_exc = None
            break
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(0.15)
    if last_exc is not None:
        return {"status": "unavailable", "reason": "rdap unreachable"}

    if code == 404:
        return {"status": "unavailable", "source": "rdap_registry", "reason": "domain not registered (rdap 404)"}
    if code == 429:
        return {"status": "unavailable", "reason": "rdap rate limited"}
    if code != 200:
        return {"status": "unavailable", "reason": f"rdap http {code}"}

    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"status": "unavailable", "reason": "invalid rdap payload"}

    created: datetime | None = None
    expires: datetime | None = None
    for ev in data.get("events") or ():
        act = str(ev.get("eventAction", "")).lower()
        dt = _parse_date(str(ev.get("eventDate", "")))
        if dt is None:
            continue
        if act in {"registration", "created"} and created is None:
            created = dt
        elif act in {"expiration", "expiry"} and expires is None:
            expires = dt

    registrar = None
    privacy = False
    for ent in data.get("entities") or ():
        roles = [str(r).lower() for r in (ent.get("roles") or ())]
        if "registrar" in roles and registrar is None:
            vcard = (ent.get("vcardArray") or [None, []])[1]
            for item in vcard:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3])[:120]
                    break
        if "redacted" in json.dumps(ent).lower():
            privacy = True

    if created is None:
        return {
            "status": "unavailable",
            "source": "rdap_registry",
            "reason": "rdap omitted registration date",
            "privacy_protected": privacy,
        }

    out = {
        "status": "ok",
        "source": "rdap_registry",
        "registered_domain": domain,
        "registrar": registrar,
        "created": created.date().isoformat(),
        "domain_age_days": max((_now() - created).days, 0),
        "expires": expires.date().isoformat() if expires else None,
        "privacy_protected": privacy,
    }
    _RDAP_TTL_CACHE[domain] = (time.monotonic(), dict(out))
    return out


def probe_whois(
    host: str,
    client: WhoisClient = _raw_whois,
    rdap_transport: HttpTransport | None = None,
) -> dict[str, Any]:
    domain = registered_domain(host)
    if re.fullmatch(r"[\d.:]+", domain):
        return {"status": "skipped", "reason": "ip address host"}

    # Try structured HTTPS RDAP first for live queries unless a unit test injected a mock WHOIS client.
    rdap_result: dict[str, Any] | None = None
    if rdap_transport is not None:
        rdap_result = probe_rdap(domain, rdap_transport)
        if rdap_result.get("status") == "ok":
            return rdap_result
    elif client is _raw_whois:
        rdap_result = probe_rdap(domain)
        if rdap_result.get("status") == "ok" or rdap_result.get("reason") == "domain not registered (rdap 404)":
            return rdap_result

    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = client("whois.iana.org", tld)
        refer = _REFER_RE.search(iana)
        server = refer.group(1) if refer else "whois.iana.org"
        result = parse_whois(client(server, domain))
        result["registered_domain"] = domain
        if result.get("status") != "ok" and rdap_result and rdap_result.get("privacy_protected"):
            result["privacy_protected"] = True
        return result
    except (TimeoutError, OSError):
        if rdap_result and rdap_result.get("reason"):
            return rdap_result
        return {"status": "unavailable", "reason": "registry lookup unreachable"}


# --------------------------------------------------------------------------- Redirect Chain
class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection pinned directly to an SSRF-verified public IP address."""

    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS/1.1 connection pinned to verified public IP while validating SNI + hostname."""

    def __init__(self, host_sni: str, pinned_ip: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        super().__init__(pinned_ip, port=port, timeout=timeout, context=ctx)
        self._host_sni = host_sni
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self._host_sni)
        except Exception:
            raw.close()
            raise


_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HTML_PW_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password['\"]?", re.IGNORECASE)
_HTML_FORM_ACTION_RE = re.compile(r"<form[^>]+action\s*=\s*['\"](https?://[^'\">]+)['\"]", re.IGNORECASE)
_PASSIVE_BRAND_TITLES: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "google": ("google.com",),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "chase": ("chase.com", "jpmorganchase.com"),
    "bank of america": ("bankofamerica.com",),
}


def _inspect_passive_http_security(url: str, pinned_ip: str, timeout: float = 3.5) -> dict[str, Any]:
    """Read response security headers + max 32KB passive HTML from an SSRF-pinned IP without running JS."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"

    conn: http.client.HTTPConnection = (
        _PinnedHTTPSConnection(host, pinned_ip, port, timeout=timeout)
        if scheme == "https"
        else _PinnedHTTPConnection(pinned_ip, port, timeout=timeout)
    )
    try:
        conn.request(
            "GET",
            target,
            headers={
                "Host": parts.netloc,
                "User-Agent": "GuardURL-Inspector/1.0",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        ctype = hdrs.get("content-type", "").lower()
        body_text = ""
        if 200 <= int(resp.status) < 400 and ("html" in ctype or not ctype):
            body_text = resp.read(32_768).decode("utf-8", errors="replace")

        title_match = _HTML_TITLE_RE.search(body_text)
        page_title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:120] if title_match else ""
        has_pw = bool(_HTML_PW_INPUT_RE.search(body_text))
        reg = registered_domain(host)

        external_form_host: str | None = None
        for act_match in _HTML_FORM_ACTION_RE.finditer(body_text):
            act_host = (urlsplit(act_match.group(1)).hostname or "").lower()
            if act_host and registered_domain(act_host) != reg:
                external_form_host = act_host
                break

        mismatched_brand: str | None = None
        low_title = page_title.lower()
        for brand_key, allowed_roots in _PASSIVE_BRAND_TITLES.items():
            if brand_key in low_title and reg not in allowed_roots:
                mismatched_brand = brand_key
                break

        return {
            "final_status": int(resp.status),
            "hsts": bool(hdrs.get("strict-transport-security")),
            "csp": bool(hdrs.get("content-security-policy")),
            "x_frame_options": hdrs.get("x-frame-options"),
            "server": hdrs.get("server", "")[:60] or None,
            "page_title": page_title or None,
            "has_password_input": has_pw,
            "external_form_host": external_form_host,
            "title_brand_mismatch": mismatched_brand,
        }
    except (TimeoutError, OSError, http.client.HTTPException):
        return {}
    finally:
        conn.close()


def _default_redirect_requester(url: str, pinned_ip: str, timeout: int) -> tuple[int, dict[str, str]]:
    """Perform single-hop pinned-IP HTTP HEAD (with GET fallback) without DNS re-resolution."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"

    for method in ("HEAD", "GET"):
        conn: http.client.HTTPConnection = (
            _PinnedHTTPSConnection(host, pinned_ip, port, timeout=float(timeout))
            if scheme == "https"
            else _PinnedHTTPConnection(pinned_ip, port, timeout=float(timeout))
        )
        try:
            conn.request(
                method,
                target,
                headers={
                    "Host": parts.netloc,
                    "User-Agent": "GuardURL-Inspector/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            code = int(resp.status)
            if method == "HEAD" and code in {403, 405, 501}:
                continue
            return code, hdrs
        finally:
            conn.close()
    return 405, {}


def probe_redirects(
    url: str,
    *,
    resolver: Resolver = default_resolver,
    requester: RedirectRequester | None = None,
    max_hops: int = 5,
) -> dict[str, Any]:
    """Inspect redirect chain safely hop-by-hop, validating every destination IP against SSRF."""
    if not url or not url.lower().startswith(("http://", "https://")):
        return {"status": "NOT_CHECKED", "hops": [], "cross_domain": False}
    if requester is None and (
        os.environ.get("GUARDURL_ENABLE_LIVE_REDIRECT_PROBE", "true").strip().lower() == "false"
        or resolver is not default_resolver
    ):
        return {"status": "NOT_CHECKED", "reason": "live redirect fetch disabled", "hops": [], "cross_domain": False}

    req_fn = requester or _default_redirect_requester
    hops: list[dict[str, Any]] = []
    current = url
    initial_reg = registered_domain((urlsplit(url).hostname or "").lower())
    cross_domain = False
    redirect_to_private = False
    blocked_or_failed_reason: str | None = None

    for hop_idx in range(max_hops):
        parts = urlsplit(current)
        host = (parts.hostname or "").lower()
        try:
            ips = assert_public_host(host, resolver)
        except UnsafeTargetError as exc:
            redirect_to_private = hop_idx > 0
            blocked_or_failed_reason = str(exc)
            hops.append({"url": current, "host": host, "blocked": blocked_or_failed_reason})
            break
        try:
            # Prefer IPv4 pinned address and try one fallback IP if the first times out cleanly.
            last_req_exc: Exception | None = None
            code = 0
            hdrs: dict[str, str] = {}
            used_ip = ips[0]
            for cand_ip in ips[:2]:
                try:
                    code, hdrs = req_fn(current, cand_ip, int(max(PROBE_TIMEOUT_SECONDS, 5.0)))
                    used_ip = cand_ip
                    last_req_exc = None
                    break
                except (TimeoutError, OSError, urllib.error.URLError) as exc:
                    last_req_exc = exc
            if last_req_exc is not None:
                raise last_req_exc
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            return {
                "status": "UNAVAILABLE",
                "reason": exc.__class__.__name__,
                "hops": hops,
                "cross_domain": cross_domain,
                "redirect_to_private": redirect_to_private,
            }
        hops.append({"url": current, "host": host, "status": code})
        loc = hdrs.get("location")
        if 300 <= code < 400 and loc:
            next_url = urljoin(current, loc.strip())
            next_host = (urlsplit(next_url).hostname or "").lower()
            if next_host and registered_domain(next_host) != initial_reg:
                cross_domain = True
            current = next_url
            continue
        break

    http_security: dict[str, Any] = {}
    if requester is None and resolver is default_resolver and hops and "status" in hops[-1] and not blocked_or_failed_reason:
        http_security = _inspect_passive_http_security(current, used_ip)

    if redirect_to_private or (blocked_or_failed_reason and ("non-public" in blocked_or_failed_reason or "internal" in blocked_or_failed_reason)):
        status = "DETECTED"
    elif blocked_or_failed_reason or not any("status" in h for h in hops):
        status = "FAILED"
    elif cross_domain or len(hops) > 2:
        status = "WARNING"
    else:
        status = "PASSED"
    return {
        "status": status,
        "reason": blocked_or_failed_reason,
        "hops": hops,
        "hop_count": max(0, sum(1 for h in hops if "status" in h) - 1),
        "cross_domain": cross_domain,
        "redirect_to_private": redirect_to_private,
        "http_security": http_security,
    }


# --------------------------------------------------------------------------------- SIGNALS
@dataclass(frozen=True, slots=True)
class Signal:
    id: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info" | "positive"
    title: str
    detail: str
    source: str = "enrichment"
    category: str = "domain_reputation"
    verified: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "signal_id": self.id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.detail,
            "source": self.source,
            "category": self.category,
            "verified": self.verified,
        }


def derive_signals(enrichment: dict[str, Any]) -> list[Signal]:
    signals: list[Signal] = []
    dns = enrichment.get("dns", {})
    tls = enrichment.get("tls", {})
    whois = enrichment.get("whois", {})
    redirects = enrichment.get("redirects", {})

    if dns.get("status") == "failed":
        signals.append(
            Signal(
                "dns_unresolved",
                "medium",
                "Website address does not exist",
                "The domain name does not resolve to any server on the public internet.",
                source="dns_resolver",
                category="dns_reputation",
            )
        )
    if dns.get("status") == "blocked":
        signals.append(
            Signal(
                "internal_target",
                "high",
                "Points to a private network",
                "The link resolves to an internal address, which legitimate public sites never do.",
                source="dns_resolver",
                category="url_structure",
            )
        )

    age = whois.get("domain_age_days")
    reg_source = str(whois.get("source") or "whois_port43")
    if isinstance(age, int):
        if age < 30:
            signals.append(
                Signal(
                    "domain_very_new",
                    "high",
                    "Website registered very recently",
                    f"The domain was registered {age} day(s) ago.",
                    source=reg_source,
                    category="domain_reputation",
                )
            )
        elif age < 180:
            # 30-180d alone is contextual infrastructure info; <30d triggers domain_very_new caution.
            signals.append(
                Signal(
                    "domain_new",
                    "info",
                    "Recently registered domain (contextual)",
                    f"The domain was registered {age} days ago.",
                    source=reg_source,
                    category="domain_reputation",
                )
            )
        elif age > 365 * 3:
            # Part 3.3: contextual info only — never lowers threat score
            signals.append(
                Signal(
                    "domain_established",
                    "info",
                    "Long-established domain (contextual)",
                    f"Registered {age // 365} years ago. Domain age alone does not prove current safety.",
                    source=reg_source,
                    category="domain_reputation",
                )
            )
    elif whois.get("status") in {"unavailable", "failed"}:
        signals.append(
            Signal(
                "whois_unavailable",
                "info",
                "Registration date not published",
                "Registry RDAP/WHOIS did not publish a creation date, so domain age is unknown.",
                source=reg_source,
                category="data_availability",
                verified=False,
            )
        )

    if tls.get("status") == "ok":
        if tls.get("verified") is False:
            sig_id = (
                "tls_expired"
                if tls.get("expired")
                else ("tls_hostname_mismatch" if tls.get("hostname_mismatch") else "tls_untrusted")
            )
            signals.append(
                Signal(
                    sig_id,
                    "high",
                    "Security certificate is not trusted",
                    f"TLS validation failed: {tls.get('verify_error', 'invalid certificate')}.",
                    source="tls_handshake",
                    category="tls_security",
                )
            )
        elif isinstance(tls.get("cert_age_days"), int) and tls["cert_age_days"] < 7:
            signals.append(
                Signal(
                    "tls_fresh",
                    "medium",
                    "Security certificate issued days ago",
                    f"The certificate is only {tls['cert_age_days']} day(s) old.",
                    source="tls_handshake",
                    category="tls_security",
                )
            )
        elif tls.get("verified"):
            signals.append(
                Signal(
                    "tls_valid",
                    "positive",
                    "Valid TLS certificate",
                    f"Issued by {tls.get('issuer') or 'a recognised authority'} ({tls.get('protocol') or 'TLS'}).",
                    source="tls_handshake",
                    category="tls_security",
                )
            )
    elif tls.get("status") == "failed" and dns.get("status") == "ok":
        signals.append(
            Signal(
                "no_https",
                "medium",
                "No secure HTTPS connection offered",
                "The destination failed HTTPS/TLS negotiation on port 443.",
                source="tls_handshake",
                category="tls_security",
            )
        )

    if redirects.get("redirect_to_private"):
        signals.append(
            Signal(
                "redirect_to_untrusted",
                "critical",
                "Redirect targets private/internal network",
                "HTTP redirect attempted to reach a private or loopback IP.",
                source="redirect_inspector",
                category="redirect_behavior",
            )
        )
    elif redirects.get("cross_domain"):
        signals.append(
            Signal(
                "suspicious_redirect_chain",
                "medium",
                "Cross-domain redirect observed",
                f"Redirected across {redirects.get('hop_count', 1)} external hop(s).",
                source="redirect_inspector",
                category="redirect_behavior",
            )
        )

    http_sec = redirects.get("http_security") or {}
    if http_sec.get("title_brand_mismatch") and (http_sec.get("has_password_input") or http_sec.get("external_form_host")):
        signals.append(
            Signal(
                "html_credential_bait_mismatch",
                "high",
                f"Credential form spoofing {str(http_sec['title_brand_mismatch']).title()}",
                f"Rendered page title '{http_sec.get('page_title')}' requests credentials or posts form outside official brand domain.",
                source="redirect_inspector",
                category="brand_impersonation",
            )
        )
    elif http_sec.get("external_form_host"):
        signals.append(
            Signal(
                "external_form_submission",
                "medium",
                "HTML form submits to external domain",
                f"Login/form action submits to third-party host ({http_sec['external_form_host']}).",
                source="redirect_inspector",
                category="phishing",
            )
        )

    return signals


def build_checks_matrix(enrichment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Explicit execution status matrix (Part 6): never marks unexecuted checks PASSED."""
    now_iso = enrichment.get("collected_at") or _now_iso()
    dns = enrichment.get("dns", {})
    tls = enrichment.get("tls", {})
    whois = enrichment.get("whois", {})
    redirects = enrichment.get("redirects", {})
    intel = enrichment.get("threat_intel", {})
    infra = dns.get("infrastructure") or {}
    infra_flags = [
        lbl
        for key, lbl in (("has_ns", "NS"), ("has_mx", "MX"), ("has_spf", "SPF"), ("dnssec_validated", "DNSSEC"))
        if infra.get(key)
    ]
    dns_base_detail = dns.get("reason") or f"{dns.get('address_count', 0)} public IP(s)"
    if dns.get("status") == "ok" and infra_flags:
        dns_base_detail = f"{dns_base_detail} · {'/'.join(infra_flags)}"

    http_sec = redirects.get("http_security") or {}
    sec_hdrs = [lbl for key, lbl in (("hsts", "HSTS"), ("csp", "CSP")) if http_sec.get(key)]
    redir_detail = redirects.get("reason") or f"{redirects.get('hop_count', 0)} redirect hop(s)"
    if redirects.get("status") in {"PASSED", "WARNING"} and http_sec.get("final_status"):
        redir_detail = f"HTTP {http_sec['final_status']} · {redir_detail}" + (f" · {'/'.join(sec_hdrs)}" if sec_hdrs else "")

    dns_status = (
        "DETECTED"
        if dns.get("status") == "blocked"
        else ("PASSED" if dns.get("status") == "ok" else ("FAILED" if dns.get("status") == "failed" else "UNAVAILABLE"))
    )
    tls_status = (
        "NOT_CHECKED"
        if tls.get("status") in {"skipped", None}
        else (
            "DETECTED"
            if tls.get("status") == "ok" and tls.get("verified") is False
            else (
                "PASSED"
                if tls.get("status") == "ok" and tls.get("verified")
                else ("FAILED" if tls.get("status") == "failed" else "UNAVAILABLE")
            )
        )
    )
    reg_status = (
        "NOT_CHECKED"
        if whois.get("status") == "skipped"
        else (
            "WARNING"
            if isinstance(whois.get("domain_age_days"), int) and whois["domain_age_days"] < 30
            else ("PASSED" if whois.get("status") == "ok" else "UNAVAILABLE")
        )
    )
    intel_checked_list = list(intel.get("providers_checked") or [])
    intel_unavail_list = list(intel.get("providers_unavailable") or [])
    intel_checked = bool(intel_checked_list)
    intel_status = (
        "DETECTED"
        if intel.get("confirmed_malicious")
        else ("PASSED" if intel_checked else "UNAVAILABLE")
    )
    intel_detail = (
        f"Checked: {', '.join(intel_checked_list)}"
        if intel_checked_list
        else "No active threat feeds reached"
    )
    if intel_unavail_list:
        intel_detail = f"{intel_detail} ({len(intel_unavail_list)} unconfigured/unavailable)"

    return {
        "dns": {"status": dns_status, "detail": dns_base_detail, "timestamp": now_iso},
        "tls": {"status": tls_status, "detail": tls.get("verify_error") or tls.get("issuer") or tls.get("reason") or "skipped", "timestamp": now_iso},
        "domain_registration": {"status": reg_status, "detail": whois.get("created") or whois.get("reason") or "unavailable", "timestamp": now_iso},
        "redirect_chain": {"status": redirects.get("status", "NOT_CHECKED"), "detail": redir_detail, "timestamp": now_iso},
        "threat_intelligence": {"status": intel_status, "detail": intel_detail, "timestamp": now_iso},
    }


def build_enrichment(
    host: str,
    *,
    raw_url: str | None = None,
    resolver: Resolver = default_resolver,
    record_resolver: DnsRecordResolver = _default_doh_record_lookup,
    whois_client: WhoisClient = _raw_whois,
    tls_probe: Callable[[str, list[str]], dict[str, Any]] = probe_tls,
    threat_intel_providers: list[Any] | None = None,
    redirect_requester: RedirectRequester | None = None,
) -> dict[str, Any]:
    dns = probe_dns(host, resolver, record_resolver)
    addresses = dns.get("addresses", [])

    if dns["status"] == "blocked":
        tls: dict[str, Any] = {"status": "skipped", "reason": "blocked internal target"}
        whois: dict[str, Any] = {"status": "skipped", "reason": "blocked internal target"}
        redirects: dict[str, Any] = {
            "status": "DETECTED",
            "hops": [],
            "hop_count": 0,
            "cross_domain": False,
            "redirect_to_private": False,
            "reason": dns.get("reason") or "blocked internal target",
        }
        threat_intel: dict[str, Any] = {
            "providers": [],
            "providers_checked": [],
            "providers_unavailable": [],
            "confirmed_malicious": False,
            "findings": [],
        }
    else:
        # Execute independent network probes concurrently to keep live deep scans fast.
        with ThreadPoolExecutor(max_workers=4) as pool:
            tls_fut = pool.submit(tls_probe, host, addresses) if dns["status"] == "ok" else None
            whois_fut = pool.submit(probe_whois, host, whois_client)
            redir_fut = (
                pool.submit(probe_redirects, raw_url or "", resolver=resolver, requester=redirect_requester)
                if raw_url
                else None
            )
            ti_target = raw_url or f"https://{host}/"
            ti_fut = (
                pool.submit(query_threat_intelligence, ti_target, providers=threat_intel_providers)
                if (raw_url or threat_intel_providers is not None)
                else None
            )

            tls = tls_fut.result() if tls_fut is not None else {"status": "skipped", "reason": "host unresolved"}
            whois = whois_fut.result()
            redirects = (
                redir_fut.result()
                if redir_fut is not None
                else {"status": "NOT_CHECKED", "hops": [], "cross_domain": False}
            )
            threat_intel = (
                ti_fut.result()
                if ti_fut is not None
                else {"providers": [], "providers_checked": [], "providers_unavailable": [], "confirmed_malicious": False, "findings": []}
            )

    enrichment: dict[str, Any] = {
        "dns": dns,
        "tls": tls,
        "whois": whois,
        "redirects": redirects,
        "threat_intel": threat_intel,
    }
    enrichment["signals"] = [s.as_dict() for s in derive_signals(enrichment)]
    enrichment["collected_at"] = _now_iso()
    enrichment["checks"] = build_checks_matrix(enrichment)
    return enrichment
