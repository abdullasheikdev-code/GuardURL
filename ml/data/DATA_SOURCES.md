# GuardURL Phase 2 Data Sources

| Source | Feed / Index URL | License / Terms | Collection Date (UTC) | Raw Rows | Cleaned Rows |
| --- | --- | --- | --- | ---: | ---: |
| OpenPhish Community Feed | `https://openphish.com/feed.txt` | Free community threat feed (attribution) | 2026-12-11 | 300 | 126 |
| abuse.ch URLhaus Recent CSV | `https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv` | CC0 / abuse.ch terms (free Auth-Key) | 2026-12-11 | 121169 | 23215 |
| PhishTank Online Valid CSV | `https://data.phishtank.com/data/online-valid.csv.gz` | PhishTank Developer Terms | 2026-12-11 | 42231 | 15493 |
| Tranco Top Sites List | `https://tranco-list.eu/api/lists/date/latest` | Public research list (CC BY / research citation) | 2026-12-11 | 40000 | 39913 |
| Common Crawl CDX Index (benign URLs with paths/queries) | `https://index.commoncrawl.org/collinfo.json` | Common Crawl Terms of Use | 2026-12-11 | 12000 | 11959 |
| **Total** | — | — | 2026-12-11 | **215700** | **90706** |

## Cleaning & Cross-Feed Filtering Summary

- **Canonicalization:** Lowercase scheme/host, IDNA/punycode host normalization, fragment stripping, default port removal (`80`/`443`), drop whitespace/non-HTTP(S)/invalid hosts, drop RFC1918/loopback/test hosts.
- **Invalid or dead/reserved entries dropped:** `20`
- **Empty registered-domain entries dropped:** `0`
- **Cross-feed host conflicts removed:** `85` conflicting hosts appearing in both benign sources and the three malicious feeds (`11256` rows dropped)
- **Exact normalized URL duplicates dropped:** `182`
- **Per-`(registered_domain, label)` burst cap (`max=200`):** `113536` excess rows capped (preserves 100% of unique registered domains while preventing single multi-tenant hosts such as `raw.githubusercontent.com` from dominating splits).
