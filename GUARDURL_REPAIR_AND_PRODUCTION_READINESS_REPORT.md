# GuardURL — Master Engineering Repair & Production Readiness Report

**Branch:** `feature/guardurl-security-hardening`  
**Date:** 2026-12-17  
**Scope:** End-to-end engineering repair across Risk Scoring, ML Integrity, Threat Intelligence, SSRF/Sandbox Isolation, DNS/TLS/RDAP Enrichment, Frontend & Copilot, Backend/Kafka Idempotency, and Browser Extension.

---

## 1. Original Issues Discovered & Root Causes

| # | Issue Discovered | Root Cause |
|---|---|---|
| 1 | Established/compromised domains received automatic negative risk adjustments | `services/analysis-workers/app/enrichment.py` emitted `domain_established` (`positive` = `-0.05` in `aggregator.py`) |
| 2 | Threat risk score, ML probability, and detection confidence were conflated | `aggregator.decide()` exposed one single blended `risk_score` |
| 3 | Duplicate/replayed or weak findings could distort final risk or mask missing evidence | Signals were summed without `signal_id` deduplication or `INSUFFICIENT_EVIDENCE` thresholding, and Deep Analysis omitted score-change provenance (`score_diff`) |
| 4 | Unknown HTTPS domains outside trusted lists were auto-classified as `ALLOW` safe | Rule 3 in `ml/features/guardurl_features/url_intel.py` capped clean unknown HTTPS sites to `<= 0.015` |
| 5 | Chromium sandbox launched with `--no-sandbox` and no runtime isolation gate | `services/sandbox-service/app/capture.py` passed `args=["--no-sandbox", ...]` unconditionally |
| 6 | SSRF guard missed alternative IPv4 encodings (`0x7f000001`, `2130706433`, `0177.0.0.1`) and TCP connection pinning | `ssrf.py`, `normalize.py`, `capture.py`, and extension `scanner.ts` checked standard IP formatting only; `probe_tls` / redirects lacked unified public-IP pinning |
| 7 | Frontend Deep Analysis displayed misleading `"Looks safe after a deeper check"` wording | `apps/web-dashboard/src/components/DeepAnalysisPanel.tsx` and `UrlScannerView.tsx` implied safety guarantees instead of evidence-bounded verdicts |
| 8 | Copilot accepted unescaped untrusted URL/signal strings and omitted injection filtering | `services/copilot-service/app/graph.py` did not strip control characters / prompt-override directives |
| 9 | Multi-provider threat-intel & RDAP adapters were absent | Only local Phase 2 ingestion existed; no per-provider rate-limit, auth-fail, freshness, or non-override conflict handling |
| 10 | Model ONNX integrity check omitted SHA-256 & finiteness guardrails | `services/inference-service/app/model.py` checked path existence & feature names without checksum verification |

---

## 2. Files Modified & Added

### Modified Files
- `services/analysis-workers/app/aggregator.py` — Redesigned deterministic risk engine (`threat_risk_score`, `model_probability`, `detection_confidence`, `INSUFFICIENT_EVIDENCE`, signal deduplication, age discount removal, `score_diff`, conflict resolution)
- `services/analysis-workers/app/enrichment.py` — Added RDAP-first lookup, privacy protection tracking, DNS record/NXDOMAIN/SERVFAIL error typing, TLS expiry/hostname-mismatch classification, anti-SSRF manual redirect inspection, and `checks` status matrix
- `services/analysis-workers/app/ssrf.py` — Added hex/octal/decimal IP parsing, metadata & `.svc`/`.cluster.local` blocking, and `connect_pinned_public`
- `services/analysis-workers/app/worker.py` — Added finalized `(tenant_id, scan_id)` deduplication & `raw_url` enrichment pass-through
- `services/sandbox-service/app/capture.py` — Removed `--no-sandbox`, gated capture behind `SANDBOX_ISOLATION_VERIFIED=true`, hardened IP/URL egress validation
- `ml/features/guardurl_features/url_intel.py` — Removed automatic `ALLOW` classification for unknown unverified websites
- `services/inference-service/app/model.py` — Added SHA-256 checksum & `np.isfinite` verification on ONNX load
- `services/inference-service/app/normalize.py` — Hardened `_is_private_or_reserved_ip` against hex/decimal IPv4 and CGNAT (`100.64.0.0/10`)
- `scripts/workbench_api.py` — Wired Deep Analysis `/api/v1/deep-scan` to pass `raw_url` and return `threat_risk_score`, `model_probability`, `detection_confidence`, `score_diff`, `checks`, and `threat_intel`
- `apps/web-dashboard/src/components/DeepAnalysisPanel.tsx` & `UrlScannerView.tsx` — Added evidence-bounded verdicts, 3 separated metrics, score-progression diff, check status pills, and checked/unavailable source disclosure
- `services/copilot-service/app/graph.py` — Added prompt-injection filtering for untrusted URLs & signals while preserving verified-fact checklists
- `apps/browser-extension/src/scanner.ts` & `background.ts` — Blocked RFC1918/link-local/metadata/encoded IPs from external inspection and displayed neutral `N/A` badge on API failure
- `.env.example` — Added placeholders for optional threat-intel & isolation env vars
- `tests/inference/test_unit_inference.py`, `tests/copilot/test_copilot.py`, `apps/browser-extension/src/test/scanner.test.ts`

### Added Files
- `services/analysis-workers/app/threat_intel.py` — Unified provider adapters for URLhaus, PhishTank, OpenPhish local snapshot, Google Safe Browsing v4, and VirusTotal v3
- `tests/slowpath/test_security_hardening.py` — Regression suite for domain age, deduplication, score diffs, threat-intel rate limits/conflicts, RDAP/redirect SSRF, sandbox `--no-sandbox` removal, and worker replay idempotency
- `GUARDURL_REPAIR_AND_PRODUCTION_READINESS_REPORT.md` — This completion & audit report

---

## 3. Feature & Integration Status Matrix

| Subsystem / Capability | Status | Details & Evidence |
|---|---|---|
| Explainable Risk Aggregator & `score_diff` | **IMPLEMENTED AND TESTED** | `tests/slowpath/test_security_hardening.py`, `tests/slowpath/test_slow_path.py` (53 passed) |
| Domain-Age Discount Removal & Conflict Rule | **IMPLEMENTED AND TESTED** | Verified 26-year compromised domain -> `MALICIOUS >=85/100` (`test_security_hardening.py`) |
| ONNX Integrity & Unknown Domain Safeguard | **IMPLEMENTED AND TESTED** | `tests/inference/test_unit_inference.py` (10 passed), `tests/ml` (13 passed) |
| SSRF Encoding/Metadata Guard & `--no-sandbox` Removal | **IMPLEMENTED AND TESTED** | `ssrf.py`, `capture.py`, `normalize.py`, `test_security_hardening.py`, `tests/e2e` |
| Threat Intel Adapters (URLhaus/GSB/VT/PhishTank/OpenPhish) | **IMPLEMENTED AND TESTED** | Tested with mocked HTTP transports (`200`, `401`, `404`, `429`, timeouts); live external APIs require keys in `.env` |
| RDAP, TLS Expiry/Mismatch, DNS & Redirect Inspector | **IMPLEMENTED AND TESTED** | Tested via mocked transports & live probes in `test_security_hardening.py` |
| Frontend Evidence-Bounded Verdicts & Deep Panel | **IMPLEMENTED AND TESTED** | TypeScript + `next build` exit 0; live browser UI verified |
| Security Copilot Prompt-Injection Defense | **IMPLEMENTED AND TESTED** | `tests/copilot/test_copilot.py` (5 passed) |
| Java Control Plane Auth, RBAC, Tenant RLS & Checkstyle | **IMPLEMENTED AND TESTED** | `mvnw.cmd -o -B checkstyle:check test` (0 violations, 14 passed) + `tests/e2e` (4 passed) |
| Browser Extension (MV3) SSRF Filter & Safe Fail-Open | **IMPLEMENTED AND TESTED** | `apps/browser-extension` tests (4 passed) |
| Live Multi-Container Docker Compose & AWS EKS Runtime | **IMPLEMENTED, NOT RUNTIME VERIFIED** | Docker Desktop pipe stopped locally; Compose config validated (`exit 0`); Terraform & ECR workflows await AWS credentials |
| Live Paid Threat-Intel APIs (VirusTotal / Google Safe Browsing) | **BLOCKED BY EXTERNAL DEPENDENCY** | Adapter logic implemented and unit-tested; live API keys are empty in local workspace |

---

## 4. Test Commands & Observed Results (After Final Edits)

| Suite / Check | Command | Result |
|---|---|---|
| Slow-Path & Security Hardening | `services\analysis-workers\.venv\Scripts\python.exe -m pytest -q tests/slowpath` | **53 passed** |
| Fast-Path Inference Unit | `services\inference-service\.venv\Scripts\python.exe -m pytest -q -m "not integration" tests/inference` | **10 passed** (1 integration deselected) |
| ML Core & Copilot Unit | `ml\.venv\Scripts\python.exe -m pytest -v tests/copilot tests/ml` | **18 passed** (5 Copilot + 13 ML) |
| Infra Schema & Parity Unit | `.venv\Scripts\python.exe -m pytest -q -m "not integration" tests/infra` | **67 passed** (4 Docker integration deselected) |
| Control Plane (Java) | `cd services/control-plane; .\mvnw.cmd -o -B checkstyle:check test` | **0 Checkstyle violations, 14 passed** |
| Realtime Gateway (Node/TS) | `tsc.cmd -p tsconfig.json` + `node --test dist/test/*.test.js` | **5 passed, 0 failed** |
| Browser Extension (MV3/TS) | `cd apps/browser-extension; .\node_modules\.bin\tsc.cmd -p tsconfig.test.json` + `node --test dist-test/test/*.test.js` | **4 passed, 0 failed** |
| Web Dashboard Build | `tsc.cmd --noEmit` + `npm --prefix apps/web-dashboard run build` | **Exited 0** (ESLint skipped because `eslint` is not installed locally) |
| End-to-End Local Stack Security & SLA | `ml\.venv\Scripts\python.exe -m pytest -v -s -m integration tests/e2e` | **4 passed** (`client p50=10.23ms, p99=17.76ms, server p99=10.30ms`) |

---

## 5. Remaining Honest Limitations & AWS Deployment Notes
1. **Local Windows host constraints**: Docker Desktop (`dockerDesktopLinuxEngine`) returned a local pipe error during this run, so Docker Compose integration tests were deselected and `sandbox-service` Chromium browsing stays safely disabled by default (`SANDBOX_ISOLATION_VERIFIED=false`).
2. **External API keys**: Set `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, and `PHISHTANK_API_KEY` in `.env` / AWS Secrets Manager to enable live third-party lookups beyond local OpenPhish/URLhaus/RDAP.
3. **DNS record deep lookups & live redirects**: Full DNS record (`MX`/`NS`/`TXT`/`CNAME`/`SOA`) DoH probing (`GUARDURL_ENABLE_DOH`) and active redirect chasing (`GUARDURL_ENABLE_LIVE_REDIRECT_PROBE`) default to `false` for zero unexpected outbound traffic and can be enabled via `.env`.
4. **No SOC 2 / ISO 27001 / HIPAA claims**: GuardURL enforces RBAC, RLS, redaction, and non-root execution, but no formal third-party compliance audit has been performed.
