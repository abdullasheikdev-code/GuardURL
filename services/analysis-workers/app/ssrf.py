"""Network-safety guard shared by every slow-path probe.

Slow-path workers touch hostnames chosen by an attacker (they come from scanned URLs).
Every outbound probe MUST pass through ``assert_public_host`` first so a crafted URL can never
make GuardURL reach internal services, cloud metadata endpoints or loopback.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable

Resolver = Callable[[str], list[str]]

_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".corp", ".home.arpa")


class UnsafeTargetError(ValueError):
    """Raised when a host resolves to, or is, a non-public network location."""


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def assert_public_host(host: str, resolver: Resolver = default_resolver) -> list[str]:
    """Return the public IPs for ``host`` or raise ``UnsafeTargetError``.

    Literal IPs are checked directly; names are resolved and *every* answer must be public
    (defends against DNS answers that mix public and internal addresses).
    """
    clean = host.strip().strip("[]").rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise UnsafeTargetError("empty or oversized host")
    if clean == "localhost" or clean.endswith(_BLOCKED_SUFFIXES):
        raise UnsafeTargetError("internal-only hostname")
    try:
        ipaddress.ip_address(clean.split("%", 1)[0])
        addresses = [clean]
    except ValueError:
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
