# GuardURL Competitive Benchmark Report

- **Generated:** 2026-12-18T04:34:20.015611Z
- **Domain Overlap with Train/Val:** 0 (Leakage-free: `True`)

## Held-Out Real Test Subset (`test.parquet` only)

- **Slow-Path Triage Dispatch (>= 0.021196):** Precision=0.9236, Recall=0.9467, F1=0.935, FPR=0.1567, Latency p99=2.886ms
- **User-Facing Suspicious/Block Decision (`SUSPICIOUS` / `BLOCKED`):** Precision=0.9664, Recall=0.91, F1=0.9374, FPR=0.0633
- **Strict Auto-Block Gate (>= 0.947086):** Precision=0.9899, Recall=0.4883, F1=0.654, FPR=0.01, Brier=0.10592
- **Hard-Benign Real-World Corpus (N=12):** False Positives=0 (FPR=0.0)

## All 10 Benchmark Categories (Flag/Block Gate)

| Category | Provenance | Count | Accuracy | Precision | Recall | FPR | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `legitimate_websites` | held_out_test_real | 300 | 0.8433 | 0.0 | None | 0.1567 | 2.711 |
| `phishing_urls` | held_out_test_real | 300 | 0.9633 | 1.0 | 0.9633 | None | 2.936 |
| `malware_urls` | held_out_test_real | 300 | 0.93 | 1.0 | 0.93 | None | 2.3 |
| `fake_storefronts` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 4.22 |
| `brand_impersonation` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 4.183 |
| `newly_observed_phishing` | live_public_feed | 4 | 1.0 | 1.0 | 1.0 | None | 2.716 |
| `redirect_attacks` | curated_adversarial_probe | 5 | 1.0 | 1.0 | 1.0 | 0.0 | 17.87 |
| `shared_cloud_links` | curated_adversarial_probe | 4 | 1.0 | 1.0 | 1.0 | 0.0 | 1.356 |
| `punycode_attacks` | curated_adversarial_probe | 3 | 1.0 | 1.0 | 1.0 | None | 17.097 |
| `ssrf_attempts` | curated_adversarial_probe | 8 | 1.0 | 1.0 | 1.0 | None | 1.598 |

**Overall Flag/Block Accuracy (N=934):** 0.9154 · F1=0.9379

## Competitor Integration Readiness

- `virustotal`: **NOT_CONFIGURED** (`VIRUSTOTAL_API_KEY`)
- `urlscan_io`: **NOT_CONFIGURED** (`URLSCAN_API_KEY`)
- `urlvoid_apivoid`: **NOT_CONFIGURED** (`APIVOID_API_KEY`)
