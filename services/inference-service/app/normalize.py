"""Deterministic URL validation, canonicalization, and credential separation."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit, urlunsplit

_BLOCKED_INTERNAL_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".corp",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".arpa",
)
_BLOCKED_INTERNAL_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
    }
)

_GOOGLE_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*google\.[a-z]{2,}(?:\.[a-z]{2,})?$")
_YAHOO_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*yahoo\.[a-z]{2,}(?:\.[a-z]{2,})?$")
_BING_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*bing\.com$")
_YAHOO_RU_RE = re.compile(r"(?:^|[;/])RU=([^/;?#]+)", re.IGNORECASE)
_WRAPPER_PARAM_KEYS: tuple[str, ...] = (
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "dest",
    "destination",
    "target",
    "next",
    "goto",
    "continue",
    "u",
    "ru",
)


@dataclass(frozen=True, slots=True)
class NormalizedUrl:
    """Canonical representation of a submitted URL without credentials in public cache keys."""

    normalized_url: str
    normalized_host: str
    url_hash: str
    scheme: str
    had_credentials: bool
    is_private_ip: bool
    redirect_unwrapped: bool = False
    wrapper_host: str | None = None
    wrapper_url: str | None = None


def _parse_ip_flexible(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.strip("[]").split("%", 1)[0].rstrip(".").lower()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    try:
        if candidate.startswith("0x") or candidate.isdigit():
            val = int(candidate, 16 if candidate.startswith("0x") else 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
    except ValueError:
        pass
    parts = candidate.split(".")
    if 2 <= len(parts) <= 4 and all(p for p in parts):
        if len(parts) == 4:
            octets: list[int] = []
            for p in parts:
                try:
                    base = 16 if p.startswith("0x") else (8 if len(p) > 1 and p.startswith("0") else 10)
                    num = int(p, base)
                except ValueError:
                    octets = []
                    break
                if not (0 <= num <= 255):
                    octets = []
                    break
                octets.append(num)
            if len(octets) == 4:
                return ipaddress.IPv4Address(bytes(octets))
        if all(all(ch in "0123456789abcdefx" for ch in p) for p in parts):
            try:
                return ipaddress.IPv4Address(socket.inet_aton(candidate))
            except OSError:
                pass
    return None


_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IETF_PROT_NET = ipaddress.ip_network("192.0.0.0/24")


def _is_private_or_reserved_ip(host: str) -> bool:
    clean = host.strip("[]").split("%", 1)[0].rstrip(".").lower()
    if not clean:
        return False
    if clean in _BLOCKED_INTERNAL_HOSTS or clean.endswith(_BLOCKED_INTERNAL_SUFFIXES):
        return True
    ip = _parse_ip_flexible(clean)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64_WELL_KNOWN:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and (ip in _CGNAT_NET or ip in _IETF_PROT_NET))
    )


def _canonicalize_single(raw_url: str) -> NormalizedUrl:
    """Validate and canonicalize a single HTTP(S) URL without unwrapping redirectors."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string")

    stripped = raw_url.strip()
    if not stripped or len(stripped) > 4096:
        raise ValueError("URL length must be between 1 and 4096 characters")

    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in stripped):
        raise ValueError("URL must not contain whitespace or control characters")

    try:
        parts = urlsplit(stripped)
    except ValueError as exc:
        raise ValueError("Malformed URL syntax") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http and https URL schemes are accepted")

    netloc = parts.netloc
    if not netloc:
        raise ValueError("URL host is required")

    had_credentials = False
    hostport = netloc
    if "@" in netloc:
        had_credentials = True
        _, hostport = netloc.rsplit("@", 1)

    if not hostport:
        raise ValueError("URL host is missing after credential delimiter")

    port_str: str | None = None
    if hostport.startswith("["):
        end_idx = hostport.find("]")
        if end_idx == -1:
            raise ValueError("Unclosed IPv6 host bracket")
        host_raw = hostport[1:end_idx]
        tail = hostport[end_idx + 1 :]
        if tail.startswith(":"):
            port_str = tail[1:]
        elif tail:
            raise ValueError("Invalid trailing characters after IPv6 host")
        try:
            ip = ipaddress.ip_address(host_raw)
        except ValueError as exc:
            raise ValueError("Invalid IPv6 host address") from exc
        host_norm = f"[{ip.compressed}]"
        host_key = ip.compressed
    else:
        if ":" in hostport:
            host_raw, port_str = hostport.rsplit(":", 1)
        else:
            host_raw = hostport
        host_raw = host_raw.strip().rstrip(".").lower()
        if not host_raw:
            raise ValueError("Empty URL hostname")
        try:
            host_norm = host_raw.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized domain name") from exc
        host_key = host_norm
        if "." not in host_norm and not _is_valid_ip(host_norm) and host_norm not in _BLOCKED_INTERNAL_HOSTS:
            raise ValueError("Hostname must include a valid domain suffix or IP address")

    port_suffix = ""
    if port_str is not None and port_str != "":
        if not port_str.isdigit():
            raise ValueError("URL port must be numeric")
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            raise ValueError("URL port out of range (1..65535)")
        if (scheme == "http" and port_num != 80) or (scheme == "https" and port_num != 443):
            port_suffix = f":{port_num}"

    # Strip fragments and embedded userinfo credentials from normalized canonical URL
    path = parts.path or "/"
    normalized = urlunsplit((scheme, f"{host_norm}{port_suffix}", path, parts.query, ""))
    url_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return NormalizedUrl(
        normalized_url=normalized,
        normalized_host=host_key,
        url_hash=url_hash,
        scheme=scheme,
        had_credentials=had_credentials,
        is_private_ip=_is_private_or_reserved_ip(host_key),
    )


def _try_valid_candidate(raw_val: str) -> str | None:
    candidate = raw_val.strip()
    for _ in range(2):
        if candidate.lower().startswith(("http://", "https://")):
            break
        decoded = unquote(candidate).strip()
        if decoded == candidate:
            break
        candidate = decoded
    if not candidate.lower().startswith(("http://", "https://")):
        return None
    try:
        _canonicalize_single(candidate)
        return candidate
    except ValueError:
        return None


def _decode_bing_u_param(raw_val: str) -> str | None:
    if not raw_val.startswith("a1") or len(raw_val) <= 6:
        return None
    b64_part = raw_val[2:]
    padding = "=" * (-len(b64_part) % 4)
    try:
        decoded = base64.urlsafe_b64decode(b64_part + padding).decode("utf-8", errors="strict")
    except Exception:
        return None
    return _try_valid_candidate(decoded)


def _extract_redirect_target(normalized_url: str, normalized_host: str) -> str | None:
    """Extract an HTTP(S) redirect destination URL from known redirect wrappers or query params."""
    parts: SplitResult = urlsplit(normalized_url)
    host = normalized_host.lower().rstrip(".")
    path = (parts.path or "/").lower()

    # Yahoo Search redirector path pattern: /.../RU=<percent-encoded destination>/RK=.../RS=...
    if _YAHOO_HOST_RE.match(host):
        ru_match = _YAHOO_RU_RE.search(parts.path or "")
        if ru_match:
            target = _try_valid_candidate(ru_match.group(1))
            if target:
                return target

    if not parts.query:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=False)
    if not pairs:
        return None

    candidate_keys: tuple[str, ...]
    if _GOOGLE_HOST_RE.match(host) and path.startswith("/url"):
        candidate_keys = ("q", "url")
    elif _YAHOO_HOST_RE.match(host):
        candidate_keys = ("ru", "url", "u", "q")
    elif _BING_HOST_RE.match(host) and path.startswith("/ck/"):
        candidate_keys = ("u", "url")
    elif host in {"duckduckgo.com", "www.duckduckgo.com"} and path.startswith("/l/"):
        candidate_keys = ("uddg", "url")
    elif host == "safelinks.protection.outlook.com" or host.endswith(
        ".safelinks.protection.outlook.com"
    ):
        candidate_keys = ("url",)
    elif host in {"l.facebook.com", "lm.facebook.com", "www.youtube.com", "youtube.com"} and path in {
        "/l.php",
        "/redirect",
    }:
        candidate_keys = ("u", "q", "url")
    else:
        candidate_keys = _WRAPPER_PARAM_KEYS

    param_map: dict[str, str] = {}
    for key, val in pairs:
        low_key = key.lower()
        if low_key not in param_map and val:
            param_map[low_key] = val.strip()

    for key in candidate_keys:
        raw_target = param_map.get(key)
        if not raw_target:
            continue
        if _BING_HOST_RE.match(host) and key == "u":
            bing_target = _decode_bing_u_param(raw_target)
            if bing_target:
                return bing_target
        valid = _try_valid_candidate(raw_target)
        if valid:
            return valid
    return None


def canonicalize_url(raw_url: str, *, max_unwrap_hops: int = 3) -> NormalizedUrl:
    """Validate and canonicalize an HTTP(S) URL, unwrapping known redirect wrappers first."""
    outer = _canonicalize_single(raw_url)
    current = outer
    seen = {outer.normalized_url}
    unwrapped = False

    for _ in range(max_unwrap_hops):
        target = _extract_redirect_target(current.normalized_url, current.normalized_host)
        if not target:
            break
        nxt = _canonicalize_single(target)
        if nxt.normalized_url in seen:
            break
        seen.add(nxt.normalized_url)
        unwrapped = True
        current = nxt

    if not unwrapped:
        return outer

    return NormalizedUrl(
        normalized_url=current.normalized_url,
        normalized_host=current.normalized_host,
        url_hash=current.url_hash,
        scheme=current.scheme,
        had_credentials=outer.had_credentials or current.had_credentials,
        is_private_ip=outer.is_private_ip or current.is_private_ip,
        redirect_unwrapped=True,
        wrapper_host=outer.normalized_host,
        wrapper_url=outer.normalized_url,
    )


def _is_valid_ip(candidate: str) -> bool:
    return _parse_ip_flexible(candidate) is not None
