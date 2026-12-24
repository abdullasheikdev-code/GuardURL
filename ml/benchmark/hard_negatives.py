"""Curated benign hard-negative URL corpus for zero-FP regression auditing.

Covers legitimate URLs that share lexical traits with phishing (long OAuth callbacks,
search query wrappers, developer doc URLs, deep retail slugs, cloud-hosted static docs)
so false-positive regressions are caught immediately during threshold or model changes.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HardNegativeCase:
    url: str
    category: str
    rationale: str


HARD_BENIGN_CASES: tuple[HardNegativeCase, ...] = (
    HardNegativeCase(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=12345&redirect_uri=https%3A%2F%2Fdeveloper.mozilla.org%2Fcallback&response_type=code&scope=openid%20email",
        "oauth_callback",
        "Legitimate OAuth authorization endpoint with encoded HTTPS redirect_uri parameter",
    ),
    HardNegativeCase(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&response_type=id_token",
        "oauth_callback",
        "Official Microsoft Entra ID authentication endpoint",
    ),
    HardNegativeCase(
        "https://www.google.com/search?q=paypal+customer+support+phone+number&oq=paypal",
        "search_query_brand",
        "Trusted search engine query mentioning a sensitive financial brand",
    ),
    HardNegativeCase(
        "https://r.search.yahoo.com/_ylt=Awr9DW0m/RV=2/RE=1765700000/RO=10/RU=https%3a%2f%2fwww.amazon.in%2fdp%2fB0CHWRXH8B/RK=2/RS=AbCd-",
        "search_redirect_benign",
        "Verified Yahoo search redirect wrapping a clean trusted retail product page",
    ),
    HardNegativeCase(
        "https://github.com/vercel/next.js/issues?q=is%3Aissue+is%3Aopen+login+redirect",
        "developer_portal",
        "Developer issue tracker containing keywords like login and redirect in query",
    ),
    HardNegativeCase(
        "https://docs.python.org/3/library/urllib.parse.html#urllib.parse.urlsplit",
        "documentation_deep_path",
        "Deep documentation anchor path",
    ),
    HardNegativeCase(
        "https://www.shopify.com/pricing?utm_source=bing&utm_medium=cpc&utm_campaign=enterprise_2026",
        "retail_utm_tracking",
        "Legitimate e-commerce landing page with multiple UTM query parameters",
    ),
    HardNegativeCase(
        "https://stripe.com/docs/payments/checkout/how-checkout-works",
        "payment_docs",
        "Legitimate payment provider documentation path containing checkout keywords",
    ),
    HardNegativeCase(
        "https://aws.amazon.com/console/home?region=us-east-1#/",
        "cloud_console",
        "Official AWS Console URL with fragment and region query",
    ),
    HardNegativeCase(
        "https://www.apple.com/shop/buy-iphone/iphone-16-pro",
        "retail_official",
        "Official brand retail catalog deep path",
    ),
    HardNegativeCase(
        "https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy",
        "documentation_deep_path",
        "MDN technical security guide mentioning same-origin policy",
    ),
    HardNegativeCase(
        "https://support.cloudflare.com/hc/en-us/articles/360029779472-Troubleshooting-Cloudflare-1XXX-errors",
        "support_kb",
        "Long multi-hyphen knowledge base slug on verified support domain",
    ),
)
