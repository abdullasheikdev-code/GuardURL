# GuardURL Competitive Benchmark Report

- **Generated:** 2026-12-18T03:58:05.760847Z
- **Domain Overlap with Train/Val:** 0 (Leakage-free: `True`)

## Held-Out Real Test Subset (`test.parquet` only)

- **Flagged/Slow-Path Gate (>= 0.021196):** Precision=0.9236, Recall=0.9467, F1=0.935, FPR=0.1567, Latency p99=3.28ms
- **Strict Auto-Block Gate (>= 0.947086):** Precision=0.9899, Recall=0.4883, F1=0.654, FPR=0.01, Brier=0.10592

## All 10 Benchmark Categories (Flag/Block Gate)

| Category | Provenance | Count | Accuracy | Precision | Recall | FPR | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `legitimate_websites` | held_out_test_real | 300 | 0.8433 | 0.0 | None | 0.1567 | 2.819 |
| `phishing_urls` | held_out_test_real | 300 | 0.9633 | 1.0 | 0.9633 | None | 3.353 |
| `malware_urls` | held_out_test_real | 300 | 0.93 | 1.0 | 0.93 | None | 2.91 |
| `fake_storefronts` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 1.976 |
| `brand_impersonation` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 1.216 |
| `newly_observed_phishing` | live_public_feed | 4 | 1.0 | 1.0 | 1.0 | None | 0.918 |
| `redirect_attacks` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 9.132 |
| `shared_cloud_links` | curated_adversarial_probe | 4 | 1.0 | 1.0 | 1.0 | 0.0 | 0.777 |
| `punycode_attacks` | curated_adversarial_probe | 3 | 1.0 | 1.0 | 1.0 | None | 11.806 |
| `ssrf_attempts` | curated_adversarial_probe | 8 | 1.0 | 1.0 | 1.0 | None | 0.62 |

**Overall Flag/Block Accuracy (N=934):** 0.9154 · F1=0.9379

## Competitor Integration Readiness

- `virustotal`: **NOT_CONFIGURED** (`VIRUSTOTAL_API_KEY`)
- `urlscan_io`: **NOT_CONFIGURED** (`URLSCAN_API_KEY`)
- `urlvoid_apivoid`: **NOT_CONFIGURED** (`APIVOID_API_KEY`)
