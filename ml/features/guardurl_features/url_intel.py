"""Component-aware URL parsing, tiered brand weighting, and trusted root domain safeguards."""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

_CONFIG_PATH = Path(__file__).resolve().with_name("brands.json")
_TRANCO_ROOTS_PATH = Path(__file__).resolve().with_name("tranco_trusted_roots.txt.gz")
_PORT_SUFFIX_RE = re.compile(r":(\d{1,6})$")
_MAX_SCAN_LEN = 4096
# Explicit adult/NSFW or high-risk special TLDs never eligible for trusted-platform allowances
_UNTRUSTED_CATEGORY_TLDS = frozenset({"porn", "xxx", "sex", "adult", "cam", "webcam", "tube"})

# Strictly offline PSL extractor (no HTTP requests at runtime)
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_REDIRECT_PARAM_KEYS = frozenset(
    {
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
    }
)

# Common visual homoglyphs + Cyrillic/Greek lookalikes + leetspeak digit substitutions
_LEET_AND_CONFUSABLE_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "ї": "i",
        "у": "y",
        "ÿ": "y",
        "ý": "y",
        "ɡ": "g",
        "ɩ": "i",
        "ν": "v",
    }
)
_DIGIT_ONE_AS_I_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a"})


@lru_cache(maxsize=1)
def _load_intel_config() -> dict[str, Any]:
    raw = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
    return {
        "brands": tuple(str(x).lower() for x in raw["brands"]),
        "shorteners": frozenset(str(x).lower() for x in raw["shorteners"]),
        "shared_hosting_roots": frozenset(
            str(x).lower() for x in raw.get("shared_hosting_roots", ())
        ),
        "suspicious_keywords": tuple(str(x).lower() for x in raw["suspicious_keywords"]),
        "retail_brands": tuple(str(x).lower() for x in raw.get("retail_brands", ())),
        "storefront_scam_keywords": tuple(str(x).lower() for x in raw.get("storefront_scam_keywords", ())),
        "scam_campaign_keywords": tuple(str(x).lower() for x in raw.get("scam_campaign_keywords", ())),
        "common_generic_tlds": frozenset(str(x).lower() for x in raw["common_generic_tlds"]),
        "abused_tlds": frozenset(str(x).lower() for x in raw["abused_tlds"]),
        "search_engine_slds": frozenset(str(x).lower() for x in raw.get("search_engine_slds", ())),
        "trusted_root_domains": frozenset(
            str(x).lower() for x in raw.get("trusted_root_domains", ())
        ),
    }


@lru_cache(maxsize=1)
def _load_reputable_roots() -> frozenset[str]:
    if not _TRANCO_ROOTS_PATH.exists():
        return frozenset()
    with gzip.open(_TRANCO_ROOTS_PATH, "rt", encoding="utf-8") as handle:
        return frozenset(line.strip().lower() for line in handle if line.strip())


def is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class ParsedUrlComponents:
    """Strictly decomposed URL parts preventing flat substring confusion across query strings."""

    full_text: str
    scheme: str
    host: str
    subdomain: str
    sld: str
    suffix: str
    registered_domain: str
    path: str
    query: str
    query_parameters: dict[str, tuple[str, ...]]
    netloc: str
    has_port: bool
    is_ip: bool


@dataclass(frozen=True, slots=True)
class UrlThreatSignals:
    """Tiered brand impersonation, keyword, and trusted-domain verification summary."""

    components: ParsedUrlComponents
    is_trusted_root: bool
    trusted_root_https: bool
    is_search_engine: bool
    has_at_symbol: bool
    is_punycode: bool
    subdomain_brand_hits: int
    domain_brand_impersonation_hits: int
    path_brand_hits: int
    query_brand_hits: int
    suspicious_host_path_hits: int
    open_redirect_untrusted: bool
    brand_risk_tier: Literal["high", "medium", "low", "none"]
    matched_brands_high: tuple[str, ...]
    matched_brands_path: tuple[str, ...]
    matched_brands_query_info: tuple[str, ...]
    typosquatting_detected: bool = False
    fake_storefront_cue: bool = False
    scam_campaign_cue: bool = False
    matched_retail_brands: tuple[str, ...] = ()


_EMPTY_COMPONENTS = ParsedUrlComponents(
    full_text="",
    scheme="",
    host="",
    subdomain="",
    sld="",
    suffix="",
    registered_domain="",
    path="",
    query="",
    query_parameters={},
    netloc="",
    has_port=False,
    is_ip=False,
)


def parse_url_components(raw_url: Any) -> ParsedUrlComponents:
    """Parse any URL input offline into scheme, host, registered_domain, subdomain, path, and query params."""
    if not isinstance(raw_url, str):
        return _EMPTY_COMPONENTS

    cleaned = raw_url.strip()
    if not cleaned:
        return _EMPTY_COMPONENTS

    bounded = cleaned[:_MAX_SCAN_LEN]
    has_scheme = "://" in bounded[:16]
    candidate = bounded if has_scheme else f"http://{bounded}"

    try:
        parts = urlsplit(candidate)
        scheme = parts.scheme.lower() if has_scheme else "http"
        netloc = parts.netloc
        path = parts.path
        query = parts.query
    except ValueError:
        scheme = "http"
        stripped = bounded.split("://", 1)[-1]
        netloc, _, rest = stripped.partition("/")
        path = f"/{rest}" if rest else ""
        if "?" in path:
            path, _, query = path.partition("?")
        else:
            query = ""

    host_part = netloc.rsplit("@", 1)[-1]
    has_port = False
    if host_part.startswith("["):
        end_bracket = host_part.find("]")
        if end_bracket != -1:
            host = host_part[1:end_bracket]
            tail = host_part[end_bracket + 1 :]
            if tail.startswith(":") and len(tail) > 1:
                has_port = True
        else:
            host = host_part.strip("[]")
    else:
        port_match = _PORT_SUFFIX_RE.search(host_part)
        if port_match:
            has_port = True
            host = host_part[: port_match.start()]
        else:
            host = host_part

    host_lower = host.strip().rstrip(".").lower()
    is_ip = is_ip_literal(host_lower)
    if is_ip or not host_lower:
        subdomain = ""
        sld = ""
        suffix = ""
        registered_domain = host_lower
    else:
        ext = _TLD_EXTRACT(host_lower)
        subdomain = ext.subdomain.lower()
        sld = ext.domain.lower()
        suffix = ext.suffix.lower()
        registered_domain = f"{sld}.{suffix}" if (sld and suffix) else host_lower

    query_map: dict[str, list[str]] = {}
    if query:
        for k, v in parse_qsl(query, keep_blank_values=True):
            query_map.setdefault(k.lower(), []).append(v)

    frozen_params = {k: tuple(vs) for k, vs in query_map.items()}
    return ParsedUrlComponents(
        full_text=bounded,
        scheme=scheme,
        host=host_lower,
        subdomain=subdomain,
        sld=sld,
        suffix=suffix,
        registered_domain=registered_domain,
        path=path,
        query=query,
        query_parameters=frozen_params,
        netloc=netloc,
        has_port=has_port,
        is_ip=is_ip,
    )


def _is_shared_or_shortener(host: str, registered_domain: str) -> bool:
    cfg = _load_intel_config()
    h = host.strip().rstrip(".").lower()
    reg = registered_domain.strip().rstrip(".").lower()
    if not h and not reg:
        return False
    shared = cfg["shared_hosting_roots"]
    shorteners = cfg["shorteners"]
    if reg in shared or reg in shorteners or h in shared or h in shorteners:
        return True
    return any(h.endswith(f".{root}") for root in shared)


def is_trusted_root_domain(
    registered_domain: str, sld: str = "", suffix: str = "", host: str = ""
) -> bool:
    """True when registered_domain matches an official curated platform root (covering subdomains)."""
    cfg = _load_intel_config()
    reg = registered_domain.strip().rstrip(".").lower()
    h = (host or reg).strip().rstrip(".").lower()
    if not reg or _is_shared_or_shortener(h, reg):
        return False
    if reg in cfg["trusted_root_domains"]:
        return True
    if not sld or not suffix:
        ext = _TLD_EXTRACT(reg)
        sld = ext.domain.lower()
        suffix = ext.suffix.lower()
    # Allow official major search engine international ccTLDs/SLDs on non-abused TLDs
    if sld in cfg["search_engine_slds"] and suffix:
        top_tld = suffix.split(".")[-1]
        if top_tld not in cfg["abused_tlds"]:
            return True
    return False


def is_reputable_root_domain(
    registered_domain: str, sld: str = "", suffix: str = "", host: str = ""
) -> bool:
    """True for explicit official platform roots or non-adult/non-abused Tranco Top-50K hosts."""
    reg = registered_domain.strip().rstrip(".").lower()
    h = (host or reg).strip().rstrip(".").lower()
    if not reg or _is_shared_or_shortener(h, reg):
        return False
    if is_trusted_root_domain(reg, sld, suffix, h):
        return True
    ext_suffix = suffix or _TLD_EXTRACT(reg).suffix.lower()
    top_tld = ext_suffix.split(".")[-1] if ext_suffix else ""
    cfg = _load_intel_config()
    if top_tld in _UNTRUSTED_CATEGORY_TLDS or top_tld in cfg["abused_tlds"]:
        return False
    return reg in _load_reputable_roots()


def _decode_idna_safe(host: str) -> str:
    if "xn--" not in host:
        return host
    try:
        return host.encode("ascii").decode("idna").lower()
    except UnicodeError:
        return host


def _edit_distance_le_one(a: str, b: str) -> bool:
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if a == b:
        return True
    if la == lb:
        return sum(ca != cb for ca, cb in zip(a, b, strict=True)) == 1
    shorter, longer = (a, b) if la < lb else (b, a)
    i = j = diffs = 0
    while i < len(shorter) and j < len(longer):
        if shorter[i] != longer[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def _brand_matches_sld(brand: str, sld: str, *, allow_fuzzy: bool = False) -> bool:
    """True if sld impersonates brand via compound naming, leetspeak, homoglyph, or punycode lookalike."""
    if not sld or brand == sld:
        return False
    decoded = _decode_idna_safe(sld)
    candidates = {
        sld,
        decoded,
        decoded.translate(_LEET_AND_CONFUSABLE_MAP),
        decoded.translate(_DIGIT_ONE_AS_I_MAP),
        decoded.replace("rn", "m").replace("vv", "w"),
    }
    if any(brand in cand for cand in candidates):
        return True
    if allow_fuzzy and len(brand) >= 5:
        for cand in candidates:
            for token in cand.split("-"):
                if token and token != f"{brand}s" and _edit_distance_le_one(token, brand):
                    return True
    return False


def analyze_url_threat_signals(
    raw_url: Any,
    *,
    components: ParsedUrlComponents | None = None,
) -> UrlThreatSignals:
    """Evaluate tiered brand & keyword threat signals separately across subdomain, root, path, and query."""
    comp = components or parse_url_components(raw_url)
    cfg = _load_intel_config()
    brands: tuple[str, ...] = cfg["brands"]
    keywords: tuple[str, ...] = cfg["suspicious_keywords"]

    if not comp.full_text:
        return UrlThreatSignals(
            components=comp,
            is_trusted_root=False,
            trusted_root_https=False,
            is_search_engine=False,
            has_at_symbol=False,
            is_punycode=False,
            subdomain_brand_hits=0,
            domain_brand_impersonation_hits=0,
            path_brand_hits=0,
            query_brand_hits=0,
            suspicious_host_path_hits=0,
            open_redirect_untrusted=False,
            brand_risk_tier="none",
            matched_brands_high=(),
            matched_brands_path=(),
            matched_brands_query_info=(),
        )

    official_trusted = (
        not comp.is_ip
        and is_trusted_root_domain(comp.registered_domain, comp.sld, comp.suffix, comp.host)
    )
    reputable_domain = official_trusted or (
        not comp.is_ip
        and is_reputable_root_domain(comp.registered_domain, comp.sld, comp.suffix, comp.host)
    )
    is_search_engine = (
        not comp.is_ip
        and comp.sld in cfg["search_engine_slds"]
        and official_trusted
    )
    has_at = "@" in comp.netloc or "@" in comp.full_text
    is_puny = "xn--" in comp.host or any(ord(ch) > 127 for ch in comp.host)

    host_path_lower = f"{comp.host} {comp.path}".lower()
    suspicious_host_path_hits = sum(1 for kw in keywords if kw in host_path_lower)

    sub_lower = _decode_idna_safe(comp.subdomain.lower())
    sub_folded = sub_lower.translate(_LEET_AND_CONFUSABLE_MAP)
    path_lower = comp.path.lower()
    query_lower = comp.query.lower()

    high_brands: list[str] = []
    path_brands: list[str] = []
    query_brands: list[str] = []
    typosquatting_detected = False

    sub_hits = 0
    dom_impersonation_hits = 0
    path_hits = 0
    query_hits = 0

    for brand in brands:
        in_sub = not official_trusted and (brand in sub_lower or brand in sub_folded)
        fuzzy_ok = not reputable_domain and (len(brand) >= 6 or is_puny or suspicious_host_path_hits > 0)
        in_dom = not official_trusted and _brand_matches_sld(
            brand, comp.sld, allow_fuzzy=fuzzy_ok
        )
        if in_dom and not official_trusted and brand not in comp.sld:
            typosquatting_detected = True
        if in_sub:
            sub_hits += 1
        if in_dom:
            dom_impersonation_hits += 1
        if in_sub or in_dom:
            high_brands.append(brand)

        # Path brand reference is suppressed only for official platform root domains
        if not (official_trusted and comp.scheme == "https") and brand != comp.sld and brand in path_lower:
            path_hits += 1
            path_brands.append(brand)

        if brand in query_lower:
            query_hits += 1
            query_brands.append(brand)

    # Retail fake storefront & scam campaign pattern signals (only outside official/reputable domains)
    top_tld = comp.suffix.split(".")[-1] if comp.suffix else ""
    is_abused_tld = top_tld in cfg["abused_tlds"]
    retail_hits = [
        rb
        for rb in cfg["retail_brands"]
        if not reputable_domain and rb != comp.sld and rb in host_path_lower
    ]
    storefront_kw_hits = sum(1 for kw in cfg["storefront_scam_keywords"] if kw in host_path_lower)
    scam_kw_hits = sum(1 for kw in cfg["scam_campaign_keywords"] if kw in host_path_lower)

    fake_storefront_cue = not reputable_domain and (
        (bool(retail_hits) and (storefront_kw_hits > 0 or is_abused_tld))
        or (storefront_kw_hits >= 2 and is_abused_tld)
    )
    scam_campaign_cue = not reputable_domain and scam_kw_hits > 0 and (
        is_abused_tld or _is_shared_or_shortener(comp.host, comp.registered_domain) or storefront_kw_hits > 0 or suspicious_host_path_hits > 0 or sub_hits > 0 or bool(retail_hits)
    )

    # Strict explicit allowlist ONLY: arbitrary/unverified or Tranco Top-50K domains (including
    # adult/NSFW sites) MUST NEVER receive Trusted Platform Domain status.
    trusted_root = bool(
        official_trusted
        and top_tld not in _UNTRUSTED_CATEGORY_TLDS
        and not is_puny
        and not has_at
        and sub_hits == 0
        and dom_impersonation_hits == 0
    )
    trusted_https = trusted_root and comp.scheme == "https"

    # Check if query parameters contain an open redirect targeting an untrusted external URL
    open_redirect_untrusted = False
    for key, vals in comp.query_parameters.items():
        if key not in _REDIRECT_PARAM_KEYS:
            continue
        for raw_val in vals:
            candidate = raw_val.strip()
            if not candidate.lower().startswith(("http://", "https://")):
                candidate = unquote(candidate).strip()
            if candidate.lower().startswith(("http://", "https://")):
                dest = parse_url_components(candidate)
                dest_tld = dest.suffix.split(".")[-1] if dest.suffix else ""
                benign_oauth_callback = (
                    official_trusted
                    and comp.scheme == "https"
                    and key in {"redirect_uri", "continue"}
                    and dest.scheme == "https"
                    and bool(dest.host)
                    and not dest.is_ip
                    and "xn--" not in dest.host
                    and dest_tld not in cfg["abused_tlds"]
                    and dest_tld not in _UNTRUSTED_CATEGORY_TLDS
                    and not any(_brand_matches_sld(b, dest.sld, allow_fuzzy=True) for b in brands)
                )
                if not benign_oauth_callback and dest.host and not is_trusted_root_domain(
                    dest.registered_domain, dest.sld, dest.suffix, dest.host
                ):
                    open_redirect_untrusted = True
                    break
        if open_redirect_untrusted:
            break

    tier: Literal["high", "medium", "low", "none"]
    if (
        sub_hits > 0
        or dom_impersonation_hits > 0
        or (path_hits > 0 and suspicious_host_path_hits > 0)
        or typosquatting_detected
    ):
        tier = "high"
    elif path_hits > 0 or fake_storefront_cue or scam_campaign_cue:
        tier = "medium"
    elif open_redirect_untrusted:
        tier = "medium"
    elif query_hits > 0:
        tier = "low"
    else:
        tier = "none"

    return UrlThreatSignals(
        components=comp,
        is_trusted_root=trusted_root,
        trusted_root_https=trusted_https,
        is_search_engine=is_search_engine,
        has_at_symbol=has_at,
        is_punycode=is_puny,
        subdomain_brand_hits=sub_hits,
        domain_brand_impersonation_hits=dom_impersonation_hits,
        path_brand_hits=path_hits,
        query_brand_hits=query_hits,
        suspicious_host_path_hits=suspicious_host_path_hits,
        open_redirect_untrusted=open_redirect_untrusted,
        brand_risk_tier=tier,
        matched_brands_high=tuple(high_brands),
        matched_brands_path=tuple(path_brands),
        matched_brands_query_info=tuple(query_brands),
        typosquatting_detected=typosquatting_detected,
        fake_storefront_cue=fake_storefront_cue,
        scam_campaign_cue=scam_campaign_cue,
        matched_retail_brands=tuple(retail_hits),
    )


def apply_domain_safeguard(
    raw_url: str,
    *,
    calibrated_prob: float,
    allow_threshold: float,
    block_threshold: float,
    redirect_unwrapped: bool = False,
    wrapper_host: str | None = None,
) -> tuple[float, UrlThreatSignals, str | None]:
    """Post-process ONNX calibrated score with trusted-root suppression, clean-HTTPS de-biasing, and phishing guardrails."""
    signals = analyze_url_threat_signals(raw_url)
    cfg = _load_intel_config()
    comp = signals.components
    top_tld = comp.suffix.split(".")[-1] if comp.suffix else ""
    is_abused_tld = top_tld in cfg["abused_tlds"]
    is_shared = _is_shared_or_shortener(comp.host, comp.registered_domain)
    score = float(calibrated_prob)

    # 1. Verified HTTPS platform safeguard (strict explicit allowlist only)
    if (
        signals.trusted_root_https
        and not signals.has_at_symbol
        and not comp.is_ip
        and not signals.is_punycode
        and not signals.open_redirect_untrusted
    ):
        safe_cap = min(0.015, max(0.0, allow_threshold * 0.72))
        if score > safe_cap:
            score = round(safe_cap, 6)
        if redirect_unwrapped and wrapper_host:
            note = (
                f"Redirect unwrapped ({wrapper_host} -> {comp.host}); "
                "verified allowlisted destination domain"
            )
        else:
            note = f"Verified official platform allowlist domain ({comp.registered_domain})"
        return score, signals, note

    # 2. High-risk impersonation & IDN/punycode phishing guardrail
    punycode_phish = signals.is_punycode and not signals.is_trusted_root and (
        signals.suspicious_host_path_hits > 0
        or is_abused_tld
        or signals.domain_brand_impersonation_hits > 0
        or signals.subdomain_brand_hits > 0
    )
    if (
        not signals.is_trusted_root
        and (
            signals.domain_brand_impersonation_hits > 0
            or signals.typosquatting_detected
            or (signals.subdomain_brand_hits > 0 and signals.suspicious_host_path_hits > 0)
            or (signals.path_brand_hits > 0 and signals.suspicious_host_path_hits > 0)
            or punycode_phish
        )
    ):
        floor = min(0.999, max(0.95, block_threshold))
        if score < floor:
            score = round(floor, 6)
        note = (
            "High-risk IDN/Punycode lookalike phishing domain"
            if punycode_phish
            else (
                "High-risk typosquatting lookalike domain"
                if signals.typosquatting_detected
                else "High-risk brand impersonation outside official root domain"
            )
        )
        return score, signals, note

    # 2b. Fake storefront / scam campaign guardrail (elevate into slow-path review or high risk)
    if not signals.is_trusted_root and (signals.fake_storefront_cue or signals.scam_campaign_cue):
        review_floor = round(max(score, max(0.55, block_threshold * 0.90)), 6)
        note = (
            "Detected fake storefront discount/brand lure pattern outside official domain"
            if signals.fake_storefront_cue
            else "Detected giveaway/airdrop scam campaign pattern outside verified domain"
        )
        return review_floor, signals, note

    # 3. Unknown domains outside curated and Tranco reputable lists are NEVER automatically
    # classified as safe; keep calibrated ML probability + route ambiguous/abused-TLD domains
    # without impersonation/keyword/port/encoding cues to slow-path inspection.
    sub_depth = len([lbl for lbl in comp.subdomain.split(".") if lbl]) if comp.subdomain else 0
    host_hyphens = comp.host.count("-")
    hex_chars = len(re.findall(r"%[0-9a-fA-F]{2}", comp.full_text)) * 3
    hex_ratio = hex_chars / max(1, len(comp.full_text))
    if (
        not comp.is_ip
        and not signals.has_at_symbol
        and not signals.is_punycode
        and not comp.has_port
        and comp.registered_domain not in cfg["shorteners"]
        and signals.brand_risk_tier == "none"
        and signals.suspicious_host_path_hits == 0
        and not signals.open_redirect_untrusted
        and sub_depth <= 2
        and host_hyphens <= 2
        and hex_ratio <= 0.03
    ):
        clean_https = (
            comp.scheme == "https"
            and not is_abused_tld
            and top_tld not in _UNTRUSTED_CATEGORY_TLDS
            and not is_shared
        )
        reputable_domain = not comp.is_ip and is_reputable_root_domain(
            comp.registered_domain, comp.sld, comp.suffix, comp.host
        )
        if reputable_domain and clean_https and score > 0.15:
            score = round(max(allow_threshold + 0.08, 0.15), 6)
            return (
                score,
                signals,
                f"Established domain ({comp.registered_domain}) routed for live verification",
            )
        review_cap = round(
            min(0.36 if clean_https else 0.64, max(allow_threshold + 0.10, 0.34 if clean_https else 0.58)),
            6,
        )
        if clean_https and score > review_cap:
            score = review_cap
            tld_label = f".{top_tld}" if top_tld else "unverified"
            return (
                score,
                signals,
                (
                    f"Unverified {tld_label} HTTPS domain routed for live verification "
                    "(no brand impersonation or phishing cues detected)"
                ),
            )
        if not clean_https and score >= block_threshold:
            if block_threshold > review_cap:
                score = review_cap
            tld_label = f".{top_tld}" if top_tld else "unverified"
            return (
                score,
                signals,
                (
                    f"Unverified {tld_label} domain routed for slow-path review "
                    "(no brand impersonation or credential-bait cues detected)"
                ),
            )

    return score, signals, None
