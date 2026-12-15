"""Pure, vectorized, offline lexical feature extraction for GuardURL."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import tldextract

from guardurl_features.url_intel import analyze_url_threat_signals, parse_url_components

FEATURE_VERSION = "1.0.0"

_CONFIG_PATH = Path(__file__).resolve().with_name("brands.json")
_SCHEMA_PATH = Path(__file__).resolve().with_name("feature_schema.json")

_HEX_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_ALNUM_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_PORT_SUFFIX_RE = re.compile(r":(\d{1,6})$")
_MAX_SCAN_LEN = 4096

# Strictly offline PSL extractor (no HTTP requests at runtime)
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "url_length": "Total character length of the evaluated URL string",
    "host_length": "Character length of the parsed hostname",
    "path_length": "Character length of the URL path",
    "query_length": "Character length of the URL query string",
    "digit_ratio": "Fraction of ASCII digits in the evaluated URL",
    "letter_ratio": "Fraction of ASCII letters in the evaluated URL",
    "special_char_count": "Count of non-alphanumeric characters in the evaluated URL",
    "host_entropy": "Shannon entropy of the lowercased hostname",
    "path_entropy": "Shannon entropy of the path and query string",
    "subdomain_depth": "Count of dot-separated subdomain labels",
    "tld_category": "0=other, 1=common generic, 2=ccTLD, 3=commonly abused TLD, 4=IP/none",
    "is_ip_host": "1 if host is an IPv4 or IPv6 literal, else 0",
    "is_punycode": "1 if host uses punycode (xn--) or non-ASCII IDN characters, else 0",
    "has_at_symbol": "1 if '@' appears in the evaluated URL, else 0",
    "has_explicit_port": "1 if netloc specifies an explicit port, else 0",
    "has_double_slash_in_path": "1 if '//' appears in the URL path, else 0",
    "suspicious_keyword_count": "Number of suspicious credential/action keywords present",
    "brand_in_subdomain_or_path": "Targeted brand matches in subdomain or path excluding SLD",
    "host_hyphen_count": "Count of '-' characters in hostname",
    "url_hyphen_count": "Count of '-' characters in the evaluated URL",
    "is_shortener": "1 if registered domain matches a known URL shortener, else 0",
    "longest_token_length": "Length of the longest alphanumeric token",
    "path_depth": "Count of non-empty '/' segments in the path",
    "query_param_count": "Count of '&'-separated query parameters",
    "hex_encoding_ratio": "Fraction of characters occupied by %XX hex escapes",
}

FEATURE_NAMES: tuple[str, ...] = tuple(FEATURE_DESCRIPTIONS.keys())


@lru_cache(maxsize=1)
def _load_config() -> dict[str, tuple[str, ...] | frozenset[str]]:
    raw = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
    return {
        "brands": tuple(str(x).lower() for x in raw["brands"]),
        "shorteners": frozenset(str(x).lower() for x in raw["shorteners"]),
        "suspicious_keywords": tuple(str(x).lower() for x in raw["suspicious_keywords"]),
        "common_generic_tlds": frozenset(str(x).lower() for x in raw["common_generic_tlds"]),
        "abused_tlds": frozenset(str(x).lower() for x in raw["abused_tlds"]),
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def extract_registered_domain(raw_url: Any) -> str:
    """Return offline registered domain (e.g., example.co.uk or IP literal) safely."""
    return parse_url_components(raw_url).registered_domain


def _extract_single(raw_url: Any, *, host_only: bool = False) -> list[float]:
    cfg = _load_config()
    shorteners: frozenset[str] = cfg["shorteners"]  # type: ignore[assignment]
    generic_tlds: frozenset[str] = cfg["common_generic_tlds"]  # type: ignore[assignment]
    abused_tlds: frozenset[str] = cfg["abused_tlds"]  # type: ignore[assignment]

    comp = parse_url_components(raw_url)
    if not comp.full_text:
        return [0.0] * len(FEATURE_NAMES)

    full_text = comp.full_text
    host = comp.host
    path = comp.path
    query = comp.query
    netloc = comp.netloc
    has_port = comp.has_port

    if host_only:
        eval_text = host
        eval_path = ""
        eval_query = ""
        eval_has_at = 0.0
        eval_has_port = 0.0
        eval_double_slash = 0.0
    else:
        eval_text = full_text
        eval_path = path
        eval_query = query
        eval_has_at = 1.0 if ("@" in netloc or "@" in full_text) else 0.0
        eval_has_port = 1.0 if has_port else 0.0
        eval_double_slash = 1.0 if "//" in path else 0.0

    eval_len = len(eval_text)
    host_len = len(host)
    path_len = len(eval_path)
    query_len = len(eval_query)

    digits = sum(1 for ch in eval_text if "0" <= ch <= "9")
    letters = sum(1 for ch in eval_text if ("a" <= ch <= "z") or ("A" <= ch <= "Z"))
    alnum = digits + letters
    special_chars = eval_len - alnum

    digit_ratio = digits / eval_len if eval_len else 0.0
    letter_ratio = letters / eval_len if eval_len else 0.0

    host_entropy = _shannon_entropy(host)
    path_query = f"{eval_path}?{eval_query}" if eval_query else eval_path
    path_entropy = _shannon_entropy(path_query)

    is_ip = comp.is_ip
    subdomain = comp.subdomain
    sld = comp.sld
    suffix = comp.suffix
    registered_domain = comp.registered_domain

    if is_ip or not host:
        subdomain_depth = 0
        tld_category = 4.0 if is_ip else 0.0
    else:
        subdomain_depth = len([lbl for lbl in subdomain.split(".") if lbl]) if subdomain else 0
        if not suffix:
            tld_category = 0.0
        elif suffix in abused_tlds or suffix.split(".")[-1] in abused_tlds:
            tld_category = 3.0
        elif suffix in generic_tlds or suffix.split(".")[-1] in generic_tlds:
            tld_category = 1.0
        elif len(suffix.split(".")[-1]) == 2:
            tld_category = 2.0
        else:
            tld_category = 0.0

    is_punycode = 1.0 if ("xn--" in host or any(ord(ch) > 127 for ch in host)) else 0.0

    signals = analyze_url_threat_signals(full_text, components=comp)
    if host_only:
        suspicious_hits = float(
            sum(1 for kw in cfg["suspicious_keywords"] if kw in host)  # type: ignore[operator]
        )
        brand_hits = float(signals.subdomain_brand_hits + signals.domain_brand_impersonation_hits)
    else:
        # Weight subdomain/impersonation & non-trusted path references; ignore pure ?query mentions
        suspicious_hits = float(signals.suspicious_host_path_hits)
        brand_hits = float(
            signals.subdomain_brand_hits
            + signals.domain_brand_impersonation_hits
            + signals.path_brand_hits
        )

    host_hyphens = float(host.count("-"))
    url_hyphens = float(eval_text.count("-"))
    is_shortener = 1.0 if registered_domain in shorteners else 0.0

    tokens = _ALNUM_TOKEN_RE.findall(eval_text)
    longest_token = float(max((len(t) for t in tokens), default=0))

    path_depth = float(len([seg for seg in eval_path.split("/") if seg])) if eval_path else 0.0
    query_param_count = (
        float(len([seg for seg in eval_query.split("&") if seg])) if eval_query else 0.0
    )

    hex_matches = len(_HEX_ESCAPE_RE.findall(eval_text))
    hex_ratio = (hex_matches * 3) / eval_len if eval_len else 0.0

    return [
        float(eval_len),
        float(host_len),
        float(path_len),
        float(query_len),
        float(digit_ratio),
        float(letter_ratio),
        float(special_chars),
        float(host_entropy),
        float(path_entropy),
        float(subdomain_depth),
        float(tld_category),
        1.0 if is_ip else 0.0,
        float(is_punycode),
        float(eval_has_at),
        float(eval_has_port),
        float(eval_double_slash),
        suspicious_hits,
        brand_hits,
        host_hyphens,
        url_hyphens,
        is_shortener,
        longest_token,
        path_depth,
        query_param_count,
        float(hex_ratio),
    ]


class FeatureExtractor:
    """Stateless, offline lexical feature extractor with fixed schema order."""

    version: str = FEATURE_VERSION
    feature_names: tuple[str, ...] = FEATURE_NAMES

    def __init__(self, *, host_only: bool = False) -> None:
        self.host_only = host_only

    def extract(self, urls: list[str], *, as_dataframe: bool = False) -> np.ndarray | pd.DataFrame:
        if not urls:
            empty = np.empty((0, len(self.feature_names)), dtype=np.float32)
            if as_dataframe:
                return pd.DataFrame(empty, columns=list(self.feature_names))
            return empty

        rows = [_extract_single(u, host_only=self.host_only) for u in urls]
        matrix = np.asarray(rows, dtype=np.float32)
        if as_dataframe:
            return pd.DataFrame(matrix, columns=list(self.feature_names))
        return matrix


def extract(
    urls: list[str],
    *,
    as_dataframe: bool = False,
    host_only: bool = False,
) -> np.ndarray | pd.DataFrame:
    """Extract fixed-order float32 lexical features for a batch of URLs (no network calls)."""
    return FeatureExtractor(host_only=host_only).extract(urls, as_dataframe=as_dataframe)


def build_feature_schema() -> dict[str, Any]:
    """Return the versioned feature schema dictionary matching FEATURE_NAMES order."""
    return {
        "feature_version": FEATURE_VERSION,
        "feature_count": len(FEATURE_NAMES),
        "dtype": "float32",
        "features": [
            {
                "index": idx,
                "name": name,
                "dtype": "float32",
                "description": FEATURE_DESCRIPTIONS[name],
            }
            for idx, name in enumerate(FEATURE_NAMES)
        ],
    }


def write_feature_schema(target_path: Path | None = None) -> Path:
    """Write feature_schema.json deterministically to disk."""
    out = target_path or _SCHEMA_PATH
    out.write_text(json.dumps(build_feature_schema(), indent=2) + "\n", encoding="utf-8")
    return out


def load_feature_schema(path: Path | None = None) -> dict[str, Any]:
    """Load feature_schema.json."""
    target = path or _SCHEMA_PATH
    return json.loads(target.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
