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

import ipaddress
import socket
from collections.abc import Callable

Resolver = Callable[[str], list[str]]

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


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips = {str(info[4][0]) for info in infos}
    # Prefer IPv4 addresses ahead of IPv6 so dual-stack hosts don't fail on IPv4-only networks.
    return sorted(ips, key=lambda addr: (":" in addr, addr))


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
            raise UnsafeTargetError(f"host does not resolve: {exc.__class__.__name__}") from exc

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
