"""GuardURL offline lexical URL feature extraction package."""

from guardurl_features.extractor import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    FeatureExtractor,
    extract,
    extract_registered_domain,
    load_feature_schema,
    write_feature_schema,
)
from guardurl_features.url_intel import (
    ParsedUrlComponents,
    UrlThreatSignals,
    analyze_url_threat_signals,
    apply_domain_safeguard,
    is_trusted_root_domain,
    parse_url_components,
)

__all__ = [
    "FEATURE_NAMES",
    "FEATURE_VERSION",
    "FeatureExtractor",
    "ParsedUrlComponents",
    "UrlThreatSignals",
    "analyze_url_threat_signals",
    "apply_domain_safeguard",
    "extract",
    "extract_registered_domain",
    "is_trusted_root_domain",
    "load_feature_schema",
    "parse_url_components",
    "write_feature_schema",
]
