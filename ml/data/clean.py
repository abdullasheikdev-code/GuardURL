"""URL normalization, conflict filtering, and dataset cleaning for GuardURL."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

import pandas as pd
from guardurl_features import extract_registered_domain

_DEAD_OR_TEST_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "example.com",
        "example.org",
        "example.net",
        "test.local",
        "invalid",
    }
)


def _is_private_or_reserved_ip(host: str) -> bool:
    candidate = host.strip("[]")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def normalize_url(raw_url: str) -> tuple[str, str] | None:
    """Normalize a URL and return (normalized_url, host) or None if invalid/dead."""
    if not isinstance(raw_url, str):
        return None
    stripped = raw_url.strip()
    if not stripped or len(stripped) > 4096 or any(ch.isspace() for ch in stripped):
        return None

    try:
        parts = urlsplit(stripped)
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None

    netloc = parts.netloc
    if not netloc:
        return None

    # Preserve userinfo if present, normalize host to punycode ASCII lowercase
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        userinfo = f"{userinfo}@"

    port_str: str | None = None
    if hostport.startswith("["):
        end_idx = hostport.find("]")
        if end_idx == -1:
            return None
        host_raw = hostport[1:end_idx]
        tail = hostport[end_idx + 1 :]
        if tail.startswith(":"):
            port_str = tail[1:]
        elif tail:
            return None
        try:
            ip = ipaddress.ip_address(host_raw)
            host_norm = f"[{ip.compressed}]"
            host_key = ip.compressed
        except ValueError:
            return None
    else:
        if ":" in hostport:
            host_raw, port_str = hostport.rsplit(":", 1)
        else:
            host_raw = hostport
        host_raw = host_raw.strip().rstrip(".").lower()
        if not host_raw or "." not in host_raw and not _is_private_or_reserved_ip(host_raw):
            return None
        try:
            host_norm = host_raw.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        host_key = host_norm

    if host_key in _DEAD_OR_TEST_HOSTS or _is_private_or_reserved_ip(host_key):
        return None

    # Validate & strip default ports
    normalized_port = ""
    if port_str is not None:
        if not port_str.isdigit():
            return None
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return None
        if not ((scheme == "http" and port_num == 80) or (scheme == "https" and port_num == 443)):
            normalized_port = f":{port_num}"

    clean_netloc = f"{userinfo}{host_norm}{normalized_port}"
    path = parts.path or "/"
    normalized = urlunsplit((scheme, clean_netloc, path, parts.query, ""))
    return normalized, host_key


def clean_with_audit(
    rows: Iterable[dict[str, object]],
    *,
    max_urls_per_domain: int | None = 200,
) -> tuple[pd.DataFrame, dict[str, dict[str, int]], dict[str, int]]:
    """Normalize, deduplicate, remove cross-label host conflicts, and return audit counts."""
    df_raw = pd.DataFrame(rows)
    audit: dict[str, int] = {
        "raw_total": int(len(df_raw)),
        "invalid_or_dead_dropped": 0,
        "empty_registered_domain_dropped": 0,
        "conflicting_hosts_count": 0,
        "conflicting_rows_dropped": 0,
        "duplicates_dropped": 0,
        "domain_burst_capped_dropped": 0,
        "cleaned_total": 0,
    }
    if df_raw.empty:
        empty = pd.DataFrame(
            columns=["url", "label", "source", "first_seen", "registered_domain"]
        )
        return empty, {}, audit

    stats: dict[str, dict[str, int]] = {}
    for src, cnt in df_raw["source"].value_counts().items():
        stats[str(src)] = {"raw": int(cnt), "cleaned": 0}

    norm_urls: list[str] = []
    hosts: list[str] = []
    keep_mask: list[bool] = []
    for raw in df_raw["url"].tolist():
        parsed = normalize_url(str(raw))
        if parsed is None:
            norm_urls.append("")
            hosts.append("")
            keep_mask.append(False)
        else:
            norm_urls.append(parsed[0])
            hosts.append(parsed[1])
            keep_mask.append(True)

    df = df_raw.loc[keep_mask].copy()
    audit["invalid_or_dead_dropped"] = int(len(df_raw) - len(df))

    df["url"] = [u for u, keep in zip(norm_urls, keep_mask, strict=True) if keep]
    df["host"] = [h for h, keep in zip(hosts, keep_mask, strict=True) if keep]
    df["label"] = df["label"].astype("int8")
    df["first_seen"] = pd.to_datetime(
        df["first_seen"], utc=True, errors="coerce", format="ISO8601"
    )
    df["registered_domain"] = df["url"].map(extract_registered_domain)

    before_reg = len(df)
    df = df[df["registered_domain"] != ""].copy()
    audit["empty_registered_domain_dropped"] = int(before_reg - len(df))

    # Remove any host appearing in both malicious and benign feeds
    malicious_hosts = set(df.loc[df["label"] == 1, "host"])
    benign_hosts = set(df.loc[df["label"] == 0, "host"])
    conflicting_hosts = malicious_hosts & benign_hosts
    audit["conflicting_hosts_count"] = len(conflicting_hosts)
    if conflicting_hosts:
        before_conflict = len(df)
        df = df[~df["host"].isin(conflicting_hosts)].copy()
        audit["conflicting_rows_dropped"] = int(before_conflict - len(df))

    # Deduplicate normalized URLs deterministically
    before_dedup = len(df)
    df = df.sort_values(["label", "source", "url"], ascending=[False, True, True])
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    audit["duplicates_dropped"] = int(before_dedup - len(df))

    # Cap massive per-(registered_domain, label) bursts (e.g. raw.githubusercontent.com) without dropping domains
    if max_urls_per_domain is not None and max_urls_per_domain > 0:
        before_cap = len(df)
        df = (
            df.sort_values(
                ["first_seen", "source", "url"],
                ascending=[False, True, True],
                na_position="last",
            )
            .groupby(["registered_domain", "label"], as_index=False, sort=False)
            .head(max_urls_per_domain)
            .reset_index(drop=True)
        )
        audit["domain_burst_capped_dropped"] = int(before_cap - len(df))

    audit["cleaned_total"] = int(len(df))

    for src, cnt in df["source"].value_counts().items():
        stats.setdefault(str(src), {"raw": 0, "cleaned": 0})
        stats[str(src)]["cleaned"] = int(cnt)

    result = df[["url", "label", "source", "first_seen", "registered_domain"]].copy()
    return result, stats, audit


def clean_records(rows: Iterable[dict[str, object]]) -> tuple[pd.DataFrame, dict[str, dict[str, int]]]:
    """Normalize, deduplicate, remove cross-label host conflicts, and emit schema-clean DataFrame."""
    result, stats, _audit = clean_with_audit(rows)
    return result, stats
