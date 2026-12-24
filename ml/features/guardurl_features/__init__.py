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
from guardurl_features.risk_engine import UnifiedVerdict, classify_risk_tier, normalize_unified_verdict
from guardurl_features.stage1_detector import evaluate_stage1_layers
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
    "UnifiedVerdict",
    "UrlThreatSignals",
    "analyze_url_threat_signals",
    "apply_domain_safeguard",
    "classify_risk_tier",
    "evaluate_stage1_layers",
    "extract",
    "extract_registered_domain",
    "is_trusted_root_domain",
    "load_feature_schema",
    "normalize_unified_verdict",
    "parse_url_components",
    "write_feature_schema",
]
