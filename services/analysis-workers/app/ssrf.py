"""Network-safety and anti-DNS-rebinding SSRF guard shared by every slow-path probe.

Every outbound lookup validates:
  * URL scheme (http/https only) and hostname bounds.
  * Alternative/encoded IP representations (decimal integer, hex 0x7f000001, octal 0177.0.0.1).
  * Loopback, RFC1918, link-local, CGNAT (100.64.0.0/10), IPv6 ULA/metadata (fd00:ec2::254),
    IPv4-mapped IPv6, multicast, reserved, and unspecified addresses.
  * Internal/cluster/cloud-metadata DNS names (.local, .internal, .svc, metadata.google.internal).
  * Pinning TCP connections to the already-validated public IP to eliminate TOCTOU DNS rebinding.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import queue
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

Resolver = Callable[[str], list[str]]

_DNS_CACHE: dict[str, tuple[float, list[str]]] = {}
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE_TTL_SEC = 180.0

_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".corp",
    ".home.arpa",
    ".svc",
    ".cluster.local",
)

_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
    }
)


class UnsafeTargetError(ValueError):
    """Raised when a host resolves to, or is, a non-public network location."""


_DOH_CONN_POOLS: dict[str, queue.LifoQueue[http.client.HTTPSConnection]] = {
    "dns.google": queue.LifoQueue(maxsize=6),
    "1.1.1.1": queue.LifoQueue(maxsize=6),
}


def doh_get_json(host_header: str, path_prefix: str, name: str, rtype: str, timeout: float = 0.9) -> dict:
    """Perform DoH JSON GET over a reusable keep-alive TLS socket pool (~65-140ms warm)."""
    connect_host = "dns.google" if host_header == "dns.google" else "1.1.1.1"
    pool = _DOH_CONN_POOLS.setdefault(connect_host, queue.LifoQueue(maxsize=6))
    path = f"{path_prefix}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    headers = {
        "Host": host_header,
        "Accept": "application/dns-json",
        "User-Agent": "GuardURL-DNS/1.0",
        "Connection": "keep-alive",
    }
    last_exc: Exception | None = None
    for attempt in range(2):
        conn: http.client.HTTPSConnection | None = None
        reused = False
        try:
            try:
                conn = pool.get_nowait()
                reused = True
                conn.timeout = timeout
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
            except queue.Empty:
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(connect_host, 443, timeout=timeout, context=ctx)
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(64_000)
            if resp.status != 200:
                raise OSError(f"doh http {resp.status}")
            payload = json.loads(raw.decode("utf-8"))
            try:
                pool.put_nowait(conn)
            except queue.Full:
                conn.close()
            return payload
        except (TimeoutError, OSError, http.client.HTTPException, ValueError) as exc:
            last_exc = exc
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            if attempt == 0 and (
                reused
                or isinstance(exc, (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError))
            ):
                continue
            break
    raise last_exc or OSError("doh query failed")


def warm_dns_pool() -> None:
    """Pre-establish one warm keep-alive DoH connection at server startup."""
    if os.environ.get("GUARDURL_ENABLE_DOH", "true").strip().lower() == "false":
        return
    for hh, pp in (("dns.google", "/resolve"), ("1.1.1.1", "/dns-query")):
        try:
            doh_get_json(hh, pp, "example.com", "A", timeout=2.0)
        except Exception:
            pass


def _doh_query_single(host: str, endpoint_base: str, rtype: str = "A", timeout: float = 0.8) -> list[str]:
    if "dns.google" in endpoint_base:
        payload = doh_get_json("dns.google", "/resolve", host, rtype, timeout=timeout)
    else:
        payload = doh_get_json("cloudflare-dns.com", "/dns-query", host, rtype, timeout=timeout)
    rcode = int(payload.get("Status", -1))
    if rcode == 3:
        raise socket.gaierror(socket.EAI_NONAME, "NXDOMAIN")
    ips: list[str] = []
    for ans in payload.get("Answer") or ():
        val = str(ans.get("data") or "").strip()
        try:
            ipaddress.ip_address(val)
            ips.append(val)
        except ValueError:
            continue
    return sorted(set(ips), key=lambda addr: (":" in addr, addr))


def _doh_resolve_ips(host: str, timeout: float = 0.9) -> list[str]:
    for rtype in ("A", "AAAA"):
        ips = _doh_query_single(host, "https://dns.google/resolve", rtype=rtype, timeout=timeout)
        if ips:
            return ips
    raise socket.gaierror(socket.EAI_NONAME, "No IP records resolved")


def _udp_dns_query(host: str, server: str, timeout: float = 0.7) -> list[str]:
    """Minimal pure-stdlib UDP A-record query (25-85ms, no TLS handshake overhead)."""
    labels = [p.encode("ascii") for p in host.strip(".").split(".") if p]
    if not labels or any(len(lbl) > 63 for lbl in labels):
        raise ValueError("invalid domain for udp dns")
    tid = random.randint(0, 65535)
    hdr = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
    pkt = hdr + qname + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (server, 53))
        data, _ = sock.recvfrom(512)
    finally:
        sock.close()
    if len(data) < 12:
        raise OSError("truncated udp dns response")
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if (flags & 0x0F) == 3:
        raise socket.gaierror(socket.EAI_NONAME, "NXDOMAIN")
    off = 12
    for _ in range(qd):
        while off < len(data):
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if (ln & 0xC0) == 0xC0:
                off += 2
                break
            off += 1 + ln
        off += 4
    ips: list[str] = []
    for _ in range(an):
        if off + 12 > len(data):
            break
        if (data[off] & 0xC0) == 0xC0:
            off += 2
        else:
            while off < len(data):
                ln = data[off]
                if ln == 0:
                    off += 1
                    break
                if (ln & 0xC0) == 0xC0:
                    off += 2
                    break
                off += 1 + ln
        if off + 10 > len(data):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        rdata = data[off : off + rdlen]
        off += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
    return sorted(set(ips))


def _os_resolve_ips(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips = {str(info[4][0]) for info in infos}
    return sorted(ips, key=lambda addr: (":" in addr, addr))


def default_resolver(host: str, timeout_sec: float = 0.85) -> list[str]:
    """Resolve host racing OS DNS, UDP DNS (8.8.8.8 / 1.1.1.1), and DoH with TTL cache."""
    clean = host.strip().lower()
    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        cached = _DNS_CACHE.get(clean)
        if cached and (now - cached[0]) < _DNS_CACHE_TTL_SEC:
            return list(cached[1])

    use_doh = os.environ.get("GUARDURL_ENABLE_DOH", "true").strip().lower() != "false"
    if not use_doh:
        ips = _os_resolve_ips(clean)
        if ips:
            with _DNS_CACHE_LOCK:
                _DNS_CACHE[clean] = (time.monotonic(), list(ips))
        return ips

    cap = max(0.25, float(timeout_sec))
    pool = ThreadPoolExecutor(max_workers=5)
    futs = [
        pool.submit(_udp_dns_query, clean, "8.8.8.8", cap),
        pool.submit(_udp_dns_query, clean, "1.1.1.1", cap),
        pool.submit(_os_resolve_ips, clean),
        pool.submit(_doh_query_single, clean, "https://dns.google/resolve", "A", cap),
        pool.submit(_doh_query_single, clean, "https://cloudflare-dns.com/dns-query", "A", cap),
    ]
    pending = set(futs)
    last_exc: Exception | None = None
    try:
        deadline = time.monotonic() + cap
        while pending:
            rem = max(0.05, deadline - time.monotonic())
            done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
            if not done:
                raise OSError("dns resolution timed out")
            for fut in done:
                try:
                    ips = fut.result()
                    if ips:
                        with _DNS_CACHE_LOCK:
                            if len(_DNS_CACHE) > 2048:
                                _DNS_CACHE.clear()
                            _DNS_CACHE[clean] = (time.monotonic(), list(ips))
                        return ips
                except (OSError, ValueError) as exc:
                    last_exc = exc
        raise last_exc or socket.gaierror(socket.EAI_NONAME, "Host resolution failed")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def parse_ip_flexible(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, integer, hex, octal, or short-form IP literals cleanly without network calls."""
    clean = raw_host.strip().strip("[]").split("%", 1)[0]
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Pure decimal or hex integer IPv4 (e.g. 2130706433, 0x7f000001)
    try:
        if clean.lower().startswith("0x") or clean.isdigit():
            val = int(clean, 16 if clean.lower().startswith("0x") else 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
    except ValueError:
        pass

    # Dotted octal / hex / short-form POSIX IPv4 (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1, 10.1)
    parts = clean.split(".")
    if 2 <= len(parts) <= 4 and all(p for p in parts):
        if len(parts) == 4:
            octets: list[int] = []
            for p in parts:
                try:
                    base = 16 if p.lower().startswith("0x") else (8 if len(p) > 1 and p.startswith("0") else 10)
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
        if all(all(ch in "0123456789abcdefABCDEFxX" for ch in p) for p in parts):
            try:
                packed = socket.inet_aton(clean)
                return ipaddress.IPv4Address(packed)
            except OSError:
                pass

    return None


_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IETF_PROT_NET = ipaddress.ip_network("192.0.0.0/24")


def is_public_ip(value: str) -> bool:
    ip = parse_ip_flexible(value)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64_WELL_KNOWN:
            # RFC 6052 DNS64/NAT64 well-known prefix: validate the embedded IPv4 target.
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _IETF_PROT_NET:
            return False
    return True


def assert_public_host(host: str, resolver: Resolver = default_resolver) -> list[str]:
    """Return validated public IPs for ``host`` or raise ``UnsafeTargetError``."""
    clean = host.strip().strip("[]").rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise UnsafeTargetError("empty or oversized host")
    if clean in _BLOCKED_EXACT_HOSTS or clean.endswith(_BLOCKED_SUFFIXES):
        raise UnsafeTargetError("internal-only hostname")

    parsed_ip = parse_ip_flexible(clean)
    if parsed_ip is not None:
        addresses = [str(parsed_ip)]
    else:
        try:
            addresses = resolver(clean)
        except OSError as exc:
            err_detail = (
                "timeout"
                if isinstance(exc, (TimeoutError, socket.timeout))
                or "timed out" in str(exc).lower()
                or "timeout" in str(exc).lower()
                else exc.__class__.__name__
            )
            raise UnsafeTargetError(f"host does not resolve: {err_detail}") from exc

    if not addresses:
        raise UnsafeTargetError("host has no addresses")
    for address in addresses:
        if not is_public_ip(address):
            raise UnsafeTargetError("host resolves to a non-public address")
    return addresses


def connect_pinned_public(
    host: str,
    port: int,
    *,
    timeout: float = 4.0,
    resolver: Resolver = default_resolver,
) -> tuple[socket.socket, str]:
    """Resolve ``host`` via SSRF guard and connect TCP strictly to the vetted public IP."""
    addresses = assert_public_host(host, resolver)
    last_exc: OSError | None = None
    for ip_str in addresses[:8]:
        if not is_public_ip(ip_str):
            raise UnsafeTargetError("non-public pinned IP")
        try:
            sock = socket.create_connection((ip_str, port), timeout=timeout)
            return sock, ip_str
        except OSError as exc:
            last_exc = exc
    raise last_exc or OSError("unable to connect to vetted public address")
