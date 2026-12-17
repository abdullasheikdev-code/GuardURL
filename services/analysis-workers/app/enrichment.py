"""Slow-path enrichment probes: DNS, TLS, RDAP/WHOIS, Redirects, and Threat Intel (Parts 5-8).

Every probe:
  * validates targets against the SSRF guard first (anti-DNS-rebinding pinned public TCP sockets),
  * distinguishes NXDOMAIN, timeouts, SERVFAIL, privacy-redacted RDAP, and untrusted certs explicitly,
  * reports per-check execution status in {PASSED, WARNING, DETECTED, FAILED, UNAVAILABLE, NOT_CHECKED}.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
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


def _default_doh_record_lookup(domain: str, rtype: str) -> dict[str, Any]:
    """Query DNS record types via DoH only when GUARDURL_ENABLE_DOH=true."""
    if os.environ.get("GUARDURL_ENABLE_DOH", "").strip().lower() != "true":
        return {"status": "NOT_CHECKED", "records": []}
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(rtype)}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=PROBE_TIMEOUT_SECONDS) as resp:
            payload = json.loads(resp.read(64_000).decode("utf-8"))
    except (TimeoutError, OSError, ValueError):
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

    for rtype in ("MX", "NS", "TXT", "CNAME", "SOA"):
        rec = record_resolver(clean, rtype)
        if rec.get("status") == "OK":
            extra_records[rtype] = rec.get("records", [])
            if "ad_dnssec" in rec:
                dnssec_validated = bool(rec["ad_dnssec"])
        elif rec.get("status") not in {"NOT_CHECKED"}:
            extra_records[rtype] = {"status": rec.get("status")}

    out = {
        "status": "ok",
        "addresses": addresses[:8],
        "address_count": len(addresses),
        "records": extra_records,
        "dnssec_validated": dnssec_validated,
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
    try:
        raw, pinned_ip = connect_pinned_public(
            host, port, timeout=PROBE_TIMEOUT_SECONDS, resolver=lambda _: addresses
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
        return {"status": "failed", "reason": f"tls_error:{exc.__class__.__name__}"}
    except (TimeoutError, OSError):
        return {"status": "failed", "reason": "https_unreachable"}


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
    if os.environ.get("GUARDURL_ENABLE_LIVE_RDAP", "true").strip().lower() != "true":
        return {"status": "unavailable", "reason": "rdap disabled"}
    try:
        code, raw = transport(
            "GET",
            f"https://rdap.org/domain/{urllib.parse.quote(domain)}",
            {"Accept": "application/rdap+json, application/json"},
            None,
            PROBE_TIMEOUT_SECONDS,
        )
    except (TimeoutError, OSError, urllib.error.URLError):
        return {"status": "unavailable", "reason": "rdap unreachable"}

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
        return {"status": "unavailable", "reason": "rdap omitted registration date", "privacy_protected": privacy}

    return {
        "status": "ok",
        "source": "rdap_registry",
        "registered_domain": domain,
        "registrar": registrar,
        "created": created.date().isoformat(),
        "domain_age_days": max((_now() - created).days, 0),
        "expires": expires.date().isoformat() if expires else None,
        "privacy_protected": privacy,
    }


def probe_whois(
    host: str,
    client: WhoisClient = _raw_whois,
    rdap_transport: HttpTransport | None = None,
) -> dict[str, Any]:
    domain = registered_domain(host)
    if re.fullmatch(r"[\d.:]+", domain):
        return {"status": "skipped", "reason": "ip address host"}

    if rdap_transport is not None:
        rdap = probe_rdap(domain, rdap_transport)
        if rdap.get("status") == "ok":
            return rdap

    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = client("whois.iana.org", tld)
        refer = _REFER_RE.search(iana)
        server = refer.group(1) if refer else "whois.iana.org"
        result = parse_whois(client(server, domain))
        result["registered_domain"] = domain
        return result
    except (TimeoutError, OSError):
        if rdap_transport is None and client is _raw_whois:
            rdap = probe_rdap(domain)
            if rdap.get("status") == "ok":
                return rdap
        return {"status": "unavailable", "reason": "registry lookup unreachable"}


# --------------------------------------------------------------------------- Redirect Chain
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _default_redirect_requester(url: str, pinned_ip: str, timeout: int) -> tuple[int, dict[str, str]]:
    """Perform single-hop HTTP HEAD/GET without automatic redirect following."""
    parts = urlsplit(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "GuardURL-Inspector/1.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        return int(err.code), {k.lower(): v for k, v in (err.headers or {}).items()}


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
    if requester is None and os.environ.get("GUARDURL_ENABLE_LIVE_REDIRECT_PROBE", "false").lower() != "true":
        return {"status": "NOT_CHECKED", "reason": "live redirect fetch disabled", "hops": [], "cross_domain": False}

    req_fn = requester or _default_redirect_requester
    hops: list[dict[str, Any]] = []
    current = url
    initial_reg = registered_domain((urlsplit(url).hostname or "").lower())
    cross_domain = False
    redirect_to_private = False

    for hop_idx in range(max_hops):
        parts = urlsplit(current)
        host = (parts.hostname or "").lower()
        try:
            ips = assert_public_host(host, resolver)
        except UnsafeTargetError as exc:
            redirect_to_private = hop_idx > 0
            hops.append({"url": current, "host": host, "blocked": str(exc)})
            break
        try:
            code, hdrs = req_fn(current, ips[0], int(PROBE_TIMEOUT_SECONDS))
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

    status = "DETECTED" if redirect_to_private else ("WARNING" if (cross_domain or len(hops) > 2) else "PASSED")
    return {
        "status": status,
        "hops": hops,
        "hop_count": max(0, len(hops) - 1),
        "cross_domain": cross_domain,
        "redirect_to_private": redirect_to_private,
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
            signals.append(
                Signal(
                    "domain_new",
                    "medium",
                    "Relatively new website",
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

    return signals


def build_checks_matrix(enrichment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Explicit execution status matrix (Part 6): never marks unexecuted checks PASSED."""
    now_iso = enrichment.get("collected_at") or _now_iso()
    dns = enrichment.get("dns", {})
    tls = enrichment.get("tls", {})
    whois = enrichment.get("whois", {})
    redirects = enrichment.get("redirects", {})
    intel = enrichment.get("threat_intel", {})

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
    intel_checked = bool(intel.get("providers_checked"))
    intel_status = (
        "DETECTED"
        if intel.get("confirmed_malicious")
        else ("PASSED" if intel_checked else "UNAVAILABLE")
    )

    return {
        "dns": {"status": dns_status, "detail": dns.get("reason") or f"{dns.get('address_count', 0)} public IP(s)", "timestamp": now_iso},
        "tls": {"status": tls_status, "detail": tls.get("verify_error") or tls.get("issuer") or tls.get("reason") or "skipped", "timestamp": now_iso},
        "domain_registration": {"status": reg_status, "detail": whois.get("created") or whois.get("reason") or "unavailable", "timestamp": now_iso},
        "redirect_chain": {"status": redirects.get("status", "NOT_CHECKED"), "detail": redirects.get("reason") or f"{redirects.get('hop_count', 0)} redirect hop(s)", "timestamp": now_iso},
        "threat_intelligence": {"status": intel_status, "detail": f"{len(intel.get('providers_checked', []))} feed(s) queried", "timestamp": now_iso},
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
    tls = tls_probe(host, addresses) if dns["status"] == "ok" else {"status": "skipped"}
    whois = probe_whois(host, whois_client) if dns["status"] != "blocked" else {"status": "skipped"}
    redirects = probe_redirects(raw_url or "", resolver=resolver, requester=redirect_requester) if raw_url else {
        "status": "NOT_CHECKED",
        "hops": [],
        "cross_domain": False,
    }
    threat_intel = (
        query_threat_intelligence(raw_url, providers=threat_intel_providers)
        if raw_url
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
