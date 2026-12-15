# GuardURL Security Threat Model (STRIDE)

- **Owner Phase:** Phase 8 (Scale & Hardening)
- **Scope:** Client Edge (MV3 Extension + Next.js Dashboard) -> `control-plane` -> `inference-service` -> Slow Path (`analysis-workers`, `sandbox-service`, `vision-service`) -> `realtime-service` -> `copilot-service` -> Data Stores (PostgreSQL 17, Redis Stack, Kafka KRaft, MinIO).

## Trust Boundaries
1. **Untrusted Internet Users & Attacker URLs:** Any URL string submitted to `/api/v1/scan`, `/api/v1/deep-scan`, Kafka events, DNS/TLS/WHOIS responses, and remote HTML/images fetched by `sandbox-service`.
2. **Gateway Authentication Boundary (`control-plane`):** External bearer JWTs, OAuth2 identities, API keys, and request bodies cross into verified tenant principals.
3. **Tenant Isolation Boundary (`app.tenant_id`):** Multi-tenant separation across PostgreSQL tables, Redis rate-limit counters, Kafka partition keys, MinIO keys, Socket.IO/SSE rooms, and Copilot queries.
4. **AI Advisory Boundary (`copilot-service`):** RAG output assists human analysts and cannot alter verdicts, risk scores, or allow/block lists.

## STRIDE Matrix & Verified Mitigations

| Threat | Target Component | Attack Vector | GuardURL Mitigation Implemented | Verification Evidence |
| --- | --- | --- | --- | --- |
| **Spoofing** | `control-plane`, `inference-service`, `realtime-service`, `copilot-service` | Forged `tenant_id` in JSON body, unsigned JWT (`alg=none`), stolen API key reuse | Token-only `tenant_id` extraction; `ControlPlane` rejects unknown body fields (`400`); `inference-service` & `copilot-service` use `extra="forbid"` (`422`); HS256-only signature check; SHA-256 hashed API keys (`gurl_live_*`) shown once | `ControlPlaneSecurityWebTest`, `test_copilot.py`, `realtime.test.ts` |
| **Tampering** | Kafka Events (`url.*`, `feedback.labels`) & Model Registry | Malformed schema payloads, cross-domain feedback poisoning | Every Kafka topic validated against Draft 2020-12 JSON Schemas + Pydantic v2 before publish/consume; invalid messages routed to `*.dlq`; retraining pipeline rejects feedback whose `registered_domain` overlaps test data | `test_schemas_parity.py` (67 passed), `retrain_pipeline.py` |
| **Repudiation** | Tenant Admin Actions & Analyst Labels | Denial of API key issuance, plan change, or verdict override | Immutable `audit_logs` per-tenant entries recorded for login, SSO, key creation/revocation, plan upgrades, domain policy edits, and analyst feedback | `GovernanceController.java`, `AuditLogService.java` |
| **Information Disclosure** | Logs, Database Queries, Real-Time Streams | URL userinfo (`https://user:pass@...`), token query parameters, cross-tenant `scan_reports` reads, cross-tenant SSE/Socket.IO leaks | `JsonRedactor` / `sanitize_url_for_log` scrubs credentials & sensitive query keys; PostgreSQL RLS (`guardurl_app` + `app.tenant_id`); `realtime-service` room isolation (`tenant:<tenant_id>`) | `CryptographyAndRedactionTest`, `realtime.test.ts`, `test_slow_path.py` |
| **Denial of Service** | Public Scan & Deep-Scan Endpoints | Flood of uncached scans, DNS/WHOIS slowloris tar-pits, Chromium memory exhaustion | Per-prefix Redis sliding-window rate limits (`rl:{tenant}:{key_prefix}`) scaled by subscription tier (`60 / 600 / 5000` RPM); `4.0s` socket timeouts on enrichment; `15s` sandbox timeout & `2 MB` DOM cap; HPA + KEDA Kafka-lag scaling | `SlidingWindowRateLimiter.java`, `enrichment.py`, `autoscaling-hpa-keda.yaml` |
| **Elevation of Privilege / SSRF** | `analysis-workers`, `sandbox-service`, `copilot-service` | Attacker URL targeting `127.0.0.1`, RFC1918, `169.254.169.254` metadata, DNS rebinding, or prompt injection to override verdict | Pre-probe SSRF guard (`assert_public_host` blocks loopback, private, link-local, CGNAT, internal suffixes & mixed DNS answers); Playwright `context.route()` checks every sub-resource; K8s `NetworkPolicy` drops private CIDRs; Copilot enforces `advisory_only=true, overrides_verdict=false` | `test_slow_path.py` (SSRF tests), `network-policies.yaml`, `test_copilot.py` |

## Production Residual Risks & Controls
- **Dev Fallback Toggle (`guardurl.allow-demo-auth`):** Must remain `false` in production; when `false`, unavailable PostgreSQL fails closed with HTTP `503`.
- **In-Memory Slow-Path Join Window:** Kafka partition rebalancing loses in-flight slow-path state; scans exceeding 120s finalize safely with partial evidence flagged `decision.complete=false`.
- **Sandboxed Browser Runtime:** Production clusters should attach `runtimeClassName: gvisor` or `kata` to `sandbox-service` in addition to the applied `NetworkPolicy`.
