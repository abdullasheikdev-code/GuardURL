"""Slow-path enrichment probes: DNS, TLS, RDAP/WHOIS, Redirects, and Threat Intel (Parts 5-8).

Every probe:
  * validates targets against the SSRF guard first (anti-DNS-rebinding pinned public TCP sockets),
  * distinguishes NXDOMAIN, timeouts, SERVFAIL, privacy-redacted RDAP, and untrusted certs explicitly,
  * reports per-check execution status in {PASSED, WARNING, DETECTED, FAILED, UNAVAILABLE, NOT_CHECKED}.
"""

from __future__ import annotations

import errno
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
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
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
    doh_get_json,
)
from .threat_intel import (
    FeodoTrackerProvider,
    HttpTransport,
    default_http_transport,
    query_threat_intelligence,
)

PROBE_TIMEOUT_SECONDS = 2.0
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
_TLS_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_RDAP_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_REDIRECT_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def _default_doh_record_lookup(domain: str, rtype: str) -> dict[str, Any]:
    """Query DNS record types via warm keep-alive DoH (~65-140ms) with Cloudflare fallback."""
    if os.environ.get("GUARDURL_ENABLE_DOH", "true").strip().lower() == "false":
        return {"status": "NOT_CHECKED", "records": []}
    payload: dict[str, Any] | None = None
    for host_hdr, path_prefix in (("dns.google", "/resolve"), ("cloudflare-dns.com", "/dns-query")):
        try:
            payload = doh_get_json(host_hdr, path_prefix, domain, rtype, timeout=0.9)
            break
        except (TimeoutError, OSError, http.client.HTTPException, ValueError):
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
        pool = ThreadPoolExecutor(max_workers=len(rtypes))
        futs = {rt: pool.submit(record_resolver, clean, rt) for rt in rtypes}
        try:
            done_set, _ = wait(futs.values(), timeout=1.5)
            for rtype, fut in futs.items():
                if fut in done_set:
                    try:
                        rec = fut.result()
                    except Exception:
                        rec = {"status": "UNAVAILABLE", "records": []}
                else:
                    rec = {"status": "UNAVAILABLE", "records": []}
                if rec.get("status") == "OK":
                    extra_records[rtype] = rec.get("records", [])
                    if "ad_dnssec" in rec:
                        dnssec_validated = bool(rec["ad_dnssec"])
                elif rec.get("status") not in {"NOT_CHECKED"}:
                    extra_records[rtype] = {"status": rec.get("status")}
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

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


def _classify_network_error(exc: BaseException) -> tuple[str, str]:
    """Differentiate transient network timeouts/resets/ISP blocks from closed-port no_https."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout", "tls_timeout"
    err_no = getattr(exc, "errno", None)
    if err_no in {getattr(errno, "ETIMEDOUT", -1)}:
        return "timeout", "tls_timeout"
    reason_txt = str(exc).lower()
    if "timed out" in reason_txt or "timeout" in reason_txt:
        return "timeout", "tls_timeout"
    if isinstance(exc, ConnectionResetError | BrokenPipeError) or err_no == errno.ECONNRESET or "reset" in reason_txt:
        return "connection_reset", "connection_reset"
    if isinstance(exc, ConnectionRefusedError) or err_no == errno.ECONNREFUSED or "refused" in reason_txt:
        return "connection_refused", "no_https"
    if isinstance(exc, ssl.SSLError):
        return "tls_handshake_error", f"tls_error:{exc.__class__.__name__}"
    return "network_unreachable", "network_unreachable"


def _probe_single_tls_ip(host: str, cand_ip: str, port: int, timeout: float = 2.0) -> dict[str, Any]:
    context = ssl.create_default_context()
    try:
        raw, pinned_ip = connect_pinned_public(
            host, port, timeout=timeout, resolver=lambda _, c=cand_ip: [c]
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
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        err_kind, err_reason = _classify_network_error(exc)
        return {"status": "failed", "error_kind": err_kind, "reason": err_reason}


def probe_tls(host: str, addresses: list[str], port: int = 443) -> dict[str, Any]:
    """Inspect the HTTPS certificate by racing pinned public IPs concurrently."""
    if not addresses:
        return {"status": "skipped", "reason": "no public address"}

    cache_key = f"{host.strip().lower()}:{port}"
    cached = _TLS_TTL_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0]) < 300.0:
        return dict(cached[1])

    candidates = sorted(addresses, key=lambda addr: (":" in addr, addr))[:2]
    if len(candidates) == 1:
        res = _probe_single_tls_ip(host, candidates[0], port)
    else:
        pool = ThreadPoolExecutor(max_workers=len(candidates))
        futs = [pool.submit(_probe_single_tls_ip, host, cand_ip, port) for cand_ip in candidates]
        res = {"status": "failed", "error_kind": "timeout", "reason": "tls_timeout"}
        try:
            pending = set(futs)
            deadline = time.monotonic() + 2.2
            while pending:
                rem = max(0.05, deadline - time.monotonic())
                done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
                if not done:
                    break
                for f in done:
                    cand_res = f.result()
                    if cand_res.get("status") in {"ok", "blocked"}:
                        res = cand_res
                        pending = set()
                        break
                    res = cand_res
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    if res.get("status") == "ok":
        _TLS_TTL_CACHE[cache_key] = (time.monotonic(), dict(res))
    return res


# -------------------------------------------------------------------------------- RDAP & WHOIS
def _raw_whois(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=1.5) as sock:
        sock.settimeout(1.5)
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


_DIRECT_RDAP_PREFIX: dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
    "info": "https://rdap.identitydigital.services/rdap/domain/",
}


def probe_rdap(domain: str, transport: HttpTransport = default_http_transport) -> dict[str, Any]:
    """Query public RDAP for structured registration dates without inventing unavailable fields."""
    if os.environ.get("GUARDURL_ENABLE_LIVE_RDAP", "true").strip().lower() == "false":
        return {"status": "unavailable", "reason": "rdap disabled"}
    cached = _RDAP_TTL_CACHE.get(domain)
    if cached and (time.monotonic() - cached[0]) < 1800.0:
        return dict(cached[1])
    q_dom = urllib.parse.quote(domain)
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    urls = [f"https://rdap.org/domain/{q_dom}"]
    if transport is default_http_transport and tld in _DIRECT_RDAP_PREFIX:
        urls = [f"{_DIRECT_RDAP_PREFIX[tld]}{q_dom}", f"https://rdap.org/domain/{q_dom}"]

    code = 0
    raw = b""
    last_exc: Exception | None = None
    for rdap_url in urls:
        last_exc = None
        try:
            code, raw = transport(
                "GET",
                rdap_url,
                {
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": "GuardURL-Inspector/1.0",
                },
                None,
                1.8,
            )
            if code in {200, 404, 429}:
                break
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            last_exc = exc
            continue
    if last_exc is not None and code == 0:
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
        cdisp = hdrs.get("content-disposition", "").lower()
        clean_path = (parts.path or "").split("?", 1)[0].lower()
        exec_exts = (".exe", ".msi", ".scr", ".ps1", ".bat", ".vbs", ".hta", ".apk", ".dll")
        exec_mimes = (
            "application/x-msdownload",
            "application/x-dosexec",
            "application/vnd.microsoft.portable-executable",
            "application/vnd.android.package-archive",
            "application/x-msi",
        )
        executable_payload = (
            any(mime in ctype for mime in exec_mimes)
            or any(clean_path.endswith(ext) for ext in exec_exts)
            or any(f"{ext}\"" in cdisp or cdisp.endswith(ext) for ext in exec_exts)
        )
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
            "executable_payload": executable_payload,
            "content_type": ctype[:80] or None,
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


def _single_pass_http_get(
    url: str,
    pinned_ip: str,
    timeout: float = 1.8,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Perform ONE pinned HTTP/HTTPS GET reading headers + <=32KB HTML (no extra round trip)."""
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
        code = int(resp.status)
        if 300 <= code < 400:
            return code, hdrs, {}

        ctype = hdrs.get("content-type", "").lower()
        cdisp = hdrs.get("content-disposition", "").lower()
        clean_path = (parts.path or "").split("?", 1)[0].lower()
        exec_exts = (".exe", ".msi", ".scr", ".ps1", ".bat", ".vbs", ".hta", ".apk", ".dll")
        exec_mimes = (
            "application/x-msdownload",
            "application/x-dosexec",
            "application/vnd.microsoft.portable-executable",
            "application/vnd.android.package-archive",
            "application/x-msi",
        )
        executable_payload = (
            any(mime in ctype for mime in exec_mimes)
            or any(clean_path.endswith(ext) for ext in exec_exts)
            or any(f"{ext}\"" in cdisp or cdisp.endswith(ext) for ext in exec_exts)
        )
        body_text = ""
        if 200 <= code < 400 and ("html" in ctype or not ctype):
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

        return code, hdrs, {
            "final_status": code,
            "hsts": bool(hdrs.get("strict-transport-security")),
            "csp": bool(hdrs.get("content-security-policy")),
            "x_frame_options": hdrs.get("x-frame-options"),
            "server": hdrs.get("server", "")[:60] or None,
            "page_title": page_title or None,
            "has_password_input": has_pw,
            "external_form_host": external_form_host,
            "title_brand_mismatch": mismatched_brand,
            "executable_payload": executable_payload,
            "content_type": ctype[:80] or None,
        }
    finally:
        conn.close()


def probe_redirects(
    url: str,
    *,
    resolver: Resolver = default_resolver,
    requester: RedirectRequester | None = None,
    max_hops: int = 4,
) -> dict[str, Any]:
    """Inspect redirect chain safely hop-by-hop, validating every destination IP against SSRF."""
    if not url or not url.lower().startswith(("http://", "https://")):
        return {"status": "NOT_CHECKED", "hops": [], "cross_domain": False}
    if requester is None and (
        os.environ.get("GUARDURL_ENABLE_LIVE_REDIRECT_PROBE", "true").strip().lower() == "false"
        or resolver is not default_resolver
    ):
        return {"status": "NOT_CHECKED", "reason": "live redirect fetch disabled", "hops": [], "cross_domain": False}

    use_single_pass = requester is None and resolver is default_resolver
    if use_single_pass:
        cached = _REDIRECT_TTL_CACHE.get(url)
        if cached and (time.monotonic() - cached[0]) < 120.0:
            return dict(cached[1])

    req_fn = requester or _default_redirect_requester
    hops: list[dict[str, Any]] = []
    current = url
    initial_reg = registered_domain((urlsplit(url).hostname or "").lower())
    cross_domain = False
    redirect_to_private = False
    blocked_or_failed_reason: str | None = None
    http_security: dict[str, Any] = {}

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
            last_req_exc: Exception | None = None
            code = 0
            hdrs: dict[str, str] = {}
            hop_sec: dict[str, Any] = {}
            for cand_ip in sorted(ips, key=lambda addr: (":" in addr, addr))[:2]:
                try:
                    if use_single_pass:
                        code, hdrs, hop_sec = _single_pass_http_get(current, cand_ip, timeout=1.8)
                    else:
                        code, hdrs = req_fn(current, cand_ip, int(max(PROBE_TIMEOUT_SECONDS, 2.0)))
                    last_req_exc = None
                    break
                except (TimeoutError, OSError, urllib.error.URLError, http.client.HTTPException) as exc:
                    last_req_exc = exc
            if last_req_exc is not None:
                raise last_req_exc
        except (TimeoutError, OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            err_kind, _ = _classify_network_error(exc)
            return {
                "status": "UNAVAILABLE",
                "error_kind": err_kind,
                "reason": f"{err_kind} ({exc.__class__.__name__})",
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
        if hop_sec:
            http_security = hop_sec
        break

    if redirect_to_private or (blocked_or_failed_reason and ("non-public" in blocked_or_failed_reason or "internal" in blocked_or_failed_reason)):
        status = "DETECTED"
    elif blocked_or_failed_reason or not any("status" in h for h in hops):
        status = "FAILED"
    elif cross_domain or len(hops) > 2:
        status = "WARNING"
    else:
        status = "PASSED"
    out = {
        "status": status,
        "reason": blocked_or_failed_reason,
        "hops": hops,
        "hop_count": max(0, sum(1 for h in hops if "status" in h) - 1),
        "cross_domain": cross_domain,
        "redirect_to_private": redirect_to_private,
        "http_security": http_security,
    }
    if use_single_pass and status in {"PASSED", "WARNING"}:
        _REDIRECT_TTL_CACHE[url] = (time.monotonic(), dict(out))
    return out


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
        if str(dns.get("error_kind") or "").upper() == "TIMEOUT":
            signals.append(
                Signal(
                    "dns_timeout",
                    "info",
                    "DNS lookup timed out (transient)",
                    "DNS resolution timed out during quick probe; background verification will retry.",
                    source="dns_resolver",
                    category="network_reachability",
                    verified=False,
                )
            )
        else:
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
            # Short-lived ACME CAs (Let's Encrypt 90d, ZeroSSL 90d, Google Trust Services ~90d)
            # routinely renew every 60d (~84d remaining), so recent issuance alone is NOT a threat.
            # Only flag tls_fresh when combined with suspicious indicators (domain < 30d or suspicious form/redirect).
            cert_age = tls.get("cert_age_days")
            http_sec_check = redirects.get("http_security") or {}
            corroborating_reasons: list[str] = []
            if isinstance(age, int) and age < 30:
                corroborating_reasons.append(f"newly registered domain ({age}d old)")
            if http_sec_check.get("title_brand_mismatch") or http_sec_check.get("external_form_host"):
                corroborating_reasons.append("suspicious HTML/credential form activity")
            if redirects.get("cross_domain"):
                corroborating_reasons.append("cross-domain redirect chain")
            if isinstance(cert_age, int) and cert_age < 7 and corroborating_reasons:
                signals.append(
                    Signal(
                        "tls_fresh",
                        "medium",
                        "Fresh certificate paired with suspicious indicator",
                        f"Certificate was issued {cert_age} day(s) ago on a domain with "
                        + " and ".join(corroborating_reasons)
                        + ".",
                        source="tls_handshake",
                        category="tls_security",
                    )
                )
    elif tls.get("status") == "failed" and dns.get("status") == "ok":
        err_kind = str(tls.get("error_kind") or "").lower()
        if err_kind in {"timeout", "connection_reset", "network_unreachable"}:
            reason_desc = {
                "timeout": "HTTPS handshake timed out on port 443 — may reflect an ISP/firewall block or origin timeout rather than lack of HTTPS.",
                "connection_reset": "TLS TCP connection was reset (ECONNRESET) — consistent with firewall, DPI/ISP filtering, or origin reset rather than unencrypted-only hosting.",
                "network_unreachable": "Origin network was unreachable on port 443.",
            }[err_kind]
            signals.append(
                Signal(
                    f"tls_{err_kind}",
                    "info",
                    f"HTTPS probe blocked or timed out ({err_kind.replace('_', ' ')})",
                    reason_desc,
                    source="tls_handshake",
                    category="network_reachability",
                )
            )
        else:
            signals.append(
                Signal(
                    "no_https",
                    "medium",
                    "No secure HTTPS connection offered",
                    "Port 443 actively refused or rejected TLS negotiation without a valid HTTPS service.",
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
    if http_sec.get("executable_payload"):
        signals.append(
            Signal(
                "executable_payload_delivery",
                "high",
                "Direct executable/binary payload delivery detected",
                f"HTTP endpoint serves an executable or installer payload ({http_sec.get('content_type') or 'executable path'}).",
                source="redirect_inspector",
                category="malware",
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

    dns_err_kind = str(dns.get("error_kind") or "").upper()
    dns_status = (
        "DETECTED"
        if dns.get("status") == "blocked"
        else (
            "PASSED"
            if dns.get("status") == "ok"
            else (
                "UNAVAILABLE"
                if (dns.get("status") == "failed" and dns_err_kind == "TIMEOUT")
                else ("FAILED" if dns.get("status") == "failed" else "UNAVAILABLE")
            )
        )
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
    total_ti_count = len(intel_checked_list) + len(intel_unavail_list)
    if intel.get("confirmed_malicious"):
        intel_status = "DETECTED"
    elif not intel_checked_list:
        intel_status = "UNAVAILABLE"
    elif intel_unavail_list and len(intel_checked_list) <= len(intel_unavail_list):
        intel_status = "PARTIAL"
    else:
        intel_status = "PASSED"

    if intel_checked_list:
        prefix = f"{len(intel_checked_list)}/{total_ti_count}" if total_ti_count > 0 else f"{len(intel_checked_list)}"
        intel_detail = f"{prefix} active feeds checked: {', '.join(intel_checked_list)}"
    else:
        intel_detail = "No active threat feeds reached"
    if intel_unavail_list:
        intel_detail = f"{intel_detail} ({len(intel_unavail_list)} unconfigured/unavailable)"

    tls_detail = tls.get("verify_error") or tls.get("issuer") or tls.get("reason") or "skipped"
    if tls_status == "FAILED" and tls.get("error_kind"):
        tls_detail = f"{tls['error_kind']}: {tls_detail}"

    return {
        "dns": {"status": dns_status, "detail": dns_base_detail, "timestamp": now_iso},
        "tls": {
            "status": tls_status,
            "error_kind": tls.get("error_kind"),
            "detail": tls_detail,
            "timestamp": now_iso,
        },
        "domain_registration": {"status": reg_status, "detail": whois.get("created") or whois.get("reason") or "unavailable", "timestamp": now_iso},
        "redirect_chain": {
            "status": redirects.get("status", "NOT_CHECKED"),
            "error_kind": redirects.get("error_kind"),
            "detail": redir_detail,
            "timestamp": now_iso,
        },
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
    budget_seconds: float | None = None,
) -> dict[str, Any]:
    overall_deadline = (time.monotonic() + float(budget_seconds)) if budget_seconds is not None else None
    # Fast SSRF + public-IP resolution first (~0-350ms with cache/parallel DoH)
    if record_resolver is _default_doh_record_lookup:
        dns_cap = (
            (
                2.0
                if float(budget_seconds) >= 3.0
                else (1.4 if float(budget_seconds) >= 2.0 else min(0.42, max(0.20, float(budget_seconds) * 0.60)))
            )
            if budget_seconds is not None
            else 2.0
        )
        fast_resolver: Resolver = (
            (lambda h, c=dns_cap: default_resolver(h, timeout_sec=c))
            if resolver is default_resolver
            else resolver
        )
        try:
            public_ips = assert_public_host(host.strip().lower(), fast_resolver)
            ipv4 = [a for a in public_ips if ":" not in a]
            ipv6 = [a for a in public_ips if ":" in a]
            dns: dict[str, Any] = {
                "status": "ok",
                "addresses": public_ips[:8],
                "address_count": len(public_ips),
                "records": {"A": ipv4[:8], "AAAA": ipv6[:8]},
                "dnssec_validated": False,
                "infrastructure": {"has_ns": False, "has_mx": False, "has_spf": False, "dnssec_validated": False, "nameservers": []},
            }
        except UnsafeTargetError as exc:
            msg = str(exc)
            if "non-public" in msg or "internal" in msg:
                status, error_kind = "blocked", "NON_PUBLIC_ADDRESS"
            elif "nxdomain" in msg.lower() or "gaierror" in msg.lower():
                status, error_kind = "failed", "NXDOMAIN_OR_UNRESOLVED"
            elif "timeout" in msg.lower():
                status, error_kind = "failed", "TIMEOUT"
            else:
                status, error_kind = "failed", "RESOLUTION_FAILED"
            dns = {
                "status": status,
                "error_kind": error_kind,
                "reason": msg,
                "addresses": [],
                "records": {},
            }
    else:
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
        rem_budget = (
            max(0.15, overall_deadline - time.monotonic())
            if overall_deadline is not None
            else None
        )
        # Guarantee >=0.35s headroom when rem_budget>=0.60s so ti_fut settles cleanly inside wait(active_futs)
        ti_budget = (
            (max(0.15, rem_budget - 0.35) if rem_budget >= 0.60 else max(0.10, rem_budget * 0.65))
            if rem_budget is not None
            else None
        )
        pool = ThreadPoolExecutor(max_workers=5)
        dns_doh_fut = (
            pool.submit(probe_dns, host, resolver, record_resolver)
            if (record_resolver is _default_doh_record_lookup and dns["status"] == "ok")
            else None
        )
        tls_fut = pool.submit(tls_probe, host, addresses) if dns["status"] == "ok" else None
        whois_fut = pool.submit(probe_whois, host, whois_client)
        redir_fut = (
            pool.submit(probe_redirects, raw_url or "", resolver=resolver, requester=redirect_requester)
            if raw_url
            else None
        )
        ti_target = raw_url or f"https://{host}/"
        ti_fut = (
            pool.submit(
                query_threat_intelligence,
                ti_target,
                providers=threat_intel_providers,
                budget_seconds=ti_budget,
            )
            if (raw_url or threat_intel_providers is not None)
            else None
        )
        active_futs = [f for f in (dns_doh_fut, tls_fut, whois_fut, redir_fut, ti_fut) if f is not None]
        try:
            done_set, _ = wait(active_futs, timeout=rem_budget)
            if dns_doh_fut is not None and dns_doh_fut in done_set:
                dns = dns_doh_fut.result()
                addresses = dns.get("addresses", addresses)

            if tls_fut is None:
                tls = {"status": "skipped", "reason": "host unresolved"}
            elif tls_fut in done_set:
                tls = tls_fut.result()
            else:
                tls = {"status": "failed", "error_kind": "timeout", "reason": "tls_timeout"}

            if whois_fut in done_set:
                whois = whois_fut.result()
            else:
                whois = {"status": "unavailable", "reason": "rdap finishing in background"}

            if redir_fut is None:
                redirects = {"status": "NOT_CHECKED", "hops": [], "cross_domain": False}
            elif redir_fut in done_set:
                redirects = redir_fut.result()
            else:
                redirects = {"status": "UNAVAILABLE", "error_kind": "timeout", "reason": "redirect finishing in background", "hops": [], "cross_domain": False}

            if ti_fut is None:
                threat_intel = {"providers": [], "providers_checked": [], "providers_unavailable": [], "confirmed_malicious": False, "findings": []}
            elif ti_fut in done_set:
                threat_intel = ti_fut.result()
            else:
                threat_intel = {"providers": [], "providers_checked": [], "providers_unavailable": ["threat_feeds (finishing in background)"], "confirmed_malicious": False, "findings": []}
        finally:
            pool.shutdown(wait=budget_seconds is None, cancel_futures=budget_seconds is not None)

        # In-RAM check against active abuse.ch Feodo botnet C2 IPs (when live resolver returned public IPs)
        if resolver is default_resolver and threat_intel_providers is None and addresses:
            feodo_res = FeodoTrackerProvider().check_ips(addresses)
            if feodo_res and feodo_res.status == "CONFIRMED_MALICIOUS":
                threat_intel["confirmed_malicious"] = True
                threat_intel.setdefault("providers", []).append(feodo_res.as_dict())
                threat_intel.setdefault("providers_checked", []).append(feodo_res.provider)
                threat_intel.setdefault("findings", []).append(
                    {
                        "id": "abuse_ch_feodo_listed",
                        "signal_id": "abuse_ch_feodo_listed",
                        "category": "malware",
                        "severity": "critical",
                        "title": "Resolved host connects to active abuse.ch Feodo botnet C2 IP",
                        "detail": feodo_res.evidence,
                        "evidence": feodo_res.evidence,
                        "source": feodo_res.provider,
                        "confidence": feodo_res.confidence,
                        "timestamp": feodo_res.timestamp,
                        "verified": True,
                    }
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
