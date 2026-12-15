"""Slow-path enrichment probes: DNS, TLS certificate and WHOIS registration age.

Every probe:
  * passes the SSRF guard first (never touches non-public addresses),
  * has a hard timeout,
  * never raises: failures become an explicit ``status`` so unknowns are never scored as safe
    or as malicious.
"""

from __future__ import annotations

import re
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import tldextract

from .ssrf import Resolver, UnsafeTargetError, assert_public_host, default_resolver

PROBE_TIMEOUT_SECONDS = 4.0
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

WhoisClient = Callable[[str, str], str]  # (server, query) -> raw text


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------------------- DNS
def probe_dns(host: str, resolver: Resolver = default_resolver) -> dict[str, Any]:
    try:
        addresses = assert_public_host(host, resolver)
    except UnsafeTargetError as exc:
        status = "blocked" if "non-public" in str(exc) or "internal" in str(exc) else "failed"
        return {"status": status, "reason": str(exc), "addresses": []}
    return {"status": "ok", "addresses": addresses[:8], "address_count": len(addresses)}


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
    """Inspect the HTTPS certificate. Connects to an already-vetted public IP (anti-rebinding)."""
    if not addresses:
        return {"status": "skipped", "reason": "no public address"}
    target = addresses[0]
    context = ssl.create_default_context()
    try:
        with socket.create_connection((target, port), timeout=PROBE_TIMEOUT_SECONDS) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                issuer = _flatten_name(cert.get("issuer"))
                subject = _flatten_name(cert.get("subject"))
                not_before = _parse_cert_time(cert["notBefore"])
                not_after = _parse_cert_time(cert["notAfter"])
                now = _now()
                return {
                    "status": "ok",
                    "verified": True,
                    "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                    "subject": subject.get("commonName"),
                    "cert_age_days": max((now - not_before).days, 0),
                    "days_remaining": (not_after - now).days,
                    "protocol": tls.version(),
                }
    except ssl.SSLCertVerificationError as exc:
        return {"status": "ok", "verified": False, "verify_error": exc.verify_message}
    except ssl.SSLError as exc:
        return {"status": "failed", "reason": f"tls_error:{exc.__class__.__name__}"}
    except (TimeoutError, OSError):
        return {"status": "failed", "reason": "https_unreachable"}


# ------------------------------------------------------------------------------------- WHOIS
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
    if created is None:
        return {"status": "unavailable", "reason": "registration date not published"}
    return {
        "status": "ok",
        "registrar": registrar_match.group(1).strip()[:120] if registrar_match else None,
        "created": created.date().isoformat(),
        "domain_age_days": max((_now() - created).days, 0),
        "expires": expires.date().isoformat() if expires else None,
    }


def registered_domain(host: str) -> str:
    parts = _EXTRACTOR(host)
    return parts.top_domain_under_public_suffix or host


def probe_whois(host: str, client: WhoisClient = _raw_whois) -> dict[str, Any]:
    domain = registered_domain(host)
    if re.fullmatch(r"[\d.:]+", domain):
        return {"status": "skipped", "reason": "ip address host"}
    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = client("whois.iana.org", tld)
        refer = _REFER_RE.search(iana)
        server = refer.group(1) if refer else "whois.iana.org"
        result = parse_whois(client(server, domain))
        result["registered_domain"] = domain
        return result
    except (TimeoutError, OSError):
        return {"status": "unavailable", "reason": "registry lookup unreachable"}


# --------------------------------------------------------------------------------- SIGNALS
@dataclass(frozen=True, slots=True)
class Signal:
    id: str
    severity: str  # "high" | "medium" | "info" | "positive"
    title: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "severity": self.severity, "title": self.title, "detail": self.detail}


def derive_signals(enrichment: dict[str, Any]) -> list[Signal]:
    signals: list[Signal] = []
    dns = enrichment.get("dns", {})
    tls = enrichment.get("tls", {})
    whois = enrichment.get("whois", {})

    if dns.get("status") == "failed":
        signals.append(
            Signal("dns_unresolved", "medium", "Website address does not exist",
                   "The domain name does not resolve to any server on the public internet.")
        )
    if dns.get("status") == "blocked":
        signals.append(
            Signal("internal_target", "high", "Points to a private network",
                   "The link resolves to an internal address, which legitimate public sites never do.")
        )
    age = whois.get("domain_age_days")
    if isinstance(age, int):
        if age < 30:
            signals.append(
                Signal("domain_very_new", "high", "Website registered very recently",
                       f"The domain was registered {age} day(s) ago. Most phishing sites are under 30 days old.")
            )
        elif age < 180:
            signals.append(
                Signal("domain_new", "medium", "Relatively new website",
                       f"The domain was registered {age} days ago.")
            )
        elif age > 365 * 3:
            signals.append(
                Signal("domain_established", "positive", "Long-established domain",
                       f"Registered {age // 365} years ago.")
            )
    elif whois.get("status") in {"unavailable", "failed"}:
        signals.append(
            Signal("whois_unavailable", "info", "Registration date not published",
                   "The registry did not publish a creation date, so domain age could not be checked.")
        )
    if tls.get("status") == "ok":
        if tls.get("verified") is False:
            signals.append(
                Signal("tls_untrusted", "high", "Security certificate is not trusted",
                       f"Browsers would warn about this site: {tls.get('verify_error', 'invalid certificate')}.")
            )
        elif isinstance(tls.get("cert_age_days"), int) and tls["cert_age_days"] < 7:
            signals.append(
                Signal("tls_fresh", "medium", "Security certificate issued days ago",
                       f"The certificate is only {tls['cert_age_days']} day(s) old.")
            )
        elif tls.get("verified"):
            signals.append(
                Signal("tls_valid", "positive", "Valid security certificate",
                       f"Issued by {tls.get('issuer') or 'a trusted authority'}.")
            )
    elif tls.get("status") == "failed" and dns.get("status") == "ok":
        signals.append(
            Signal("no_https", "info", "No secure connection offered",
                   "The site did not accept a secure (HTTPS) connection.")
        )
    return signals


def build_enrichment(
    host: str,
    *,
    resolver: Resolver = default_resolver,
    whois_client: WhoisClient = _raw_whois,
    tls_probe: Callable[[str, list[str]], dict[str, Any]] = probe_tls,
) -> dict[str, Any]:
    dns = probe_dns(host, resolver)
    addresses = dns.get("addresses", [])
    tls = tls_probe(host, addresses) if dns["status"] == "ok" else {"status": "skipped"}
    whois = probe_whois(host, whois_client) if dns["status"] != "blocked" else {"status": "skipped"}
    enrichment: dict[str, Any] = {"dns": dns, "tls": tls, "whois": whois}
    enrichment["signals"] = [s.as_dict() for s in derive_signals(enrichment)]
    enrichment["collected_at"] = _now().isoformat().replace("+00:00", "Z")
    return enrichment
