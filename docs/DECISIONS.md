# Architecture Decision Records (ADRs)

This log captures significant architectural decisions for GuardURL. See [docs/CONVENTIONS.md](CONVENTIONS.md) for how to propose and record a new ADR.

---

## ADR Template

```markdown
## ADR-NNN: Short Title

- **Status:** Proposed | Accepted | Superseded by ADR-XXX
- **Date:** YYYY-MM-DD

**Context:** What problem or constraint forced this decision?

**Decision:** What concrete architectural choice did we make?

**Consequences:** What benefits, trade-offs, and risks follow?
```

---

## ADR-001: PostgreSQL + pgvector Instead of MongoDB, ClickHouse, or Qdrant

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** GuardURL needs ACID relational tables (`tenants`, `users`, `api_keys`, `audit_logs`, `feedback_labels`), flexible JSONB documents (`lexical_features`, `enrichment_data`, `shap_explanation`), time-partitioned `scan_reports`, and 512-dimensional CLIP vector similarity search (`brand_embeddings`). Running separate MongoDB, ClickHouse, and Qdrant clusters in v1 adds heavy operational overhead.

**Decision:** Standardize on PostgreSQL 17 with JSONB (GIN indexes), monthly range partitioning on `scan_reports`, and `pgvector` (HNSW index) as the single primary datastore.

**Consequences:** Simplifies local Docker Compose, transactional writes, backups, and tenant isolation in one datastore. Trade-off: massive analytical queries or very large vector collections may require dedicated OLAP or vector databases in later versions, which remains feasible behind service boundaries.

---

## ADR-002: Kafka KRaft with JSON Schema Instead of an Avro Schema Registry

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** Slow-path enrichment, Playwright sandboxing, CLIP matching, real-time verdict delivery, and analyst feedback depend on Kafka topics (`url.scan.requested`, `url.enrichment.completed`, `url.sandbox.completed`, `url.verdict.final`, `feedback.labels`). Adding ZooKeeper and an external Confluent Avro Schema Registry adds container weight and cross-language serialization friction across Java, Python, and Node.

**Decision:** Run Apache Kafka in KRaft mode using JSON payloads validated against versioned JSON Schemas in `libs/schemas/` (with a required `schema_version` field) and per-topic `*.dlq` dead-letter queues.

**Consequences:** Eliminates ZooKeeper and Schema Registry infrastructure while keeping events readable and uniform across stacks. Trade-off: JSON is slightly larger on the wire than binary Avro, and schema compatibility must be enforced via CI and Pydantic/JSON Schema validation.

---

## ADR-003: Fast Path vs Slow Path Evaluation Split

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** Browser pre-click interception and API consumers require `<25ms` p99 inference latency and `<40ms` p99 end-to-end latency through `control-plane`. Deep inspection—WHOIS/TLS/DNS lookups, SHAP explanations, Playwright DOM/screenshot capture, and CLIP brand matching—takes hundreds of milliseconds to seconds and cannot block synchronous responses.

**Decision:** Split URL evaluation into a synchronous fast path (`RedisBloom` `bf:known_bad_urls` -> Redis `verdict:{sha256(url)}` cache -> vectorized lexical features + LightGBM/ONNX) and an asynchronous slow path via Kafka for scores in `0.30–0.70` or cache misses, fanning out final updates through `realtime-service`.

**Consequences:** Achieves sub-40ms synchronous responses without sacrificing deep multimodal detection. Trade-off: provisional fast-path verdicts may be updated asynchronously seconds later, requiring explicit `scan_stage` tracking and live client updates.

---

## ADR-004: Java Control Plane + Python ML + Node Realtime Role Split

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** GuardURL combines distinct workloads: an enterprise security gateway (JWT/OAuth2, RBAC, SHA-256 API keys, sliding-window rate limiting, audit logging), low-latency ML/CV/RAG services, and high-concurrency WebSocket/SSE fan-out to dashboards and browser extensions. Standardizing every backend service on one runtime would compromise ecosystem fit.

**Decision:** Assign each language stack to its best-fit role: Java (Spring Boot 3) for `control-plane`; Python (FastAPI, ONNX Runtime, PyTorch, LangGraph) for `inference-service`, `analysis-workers`, `vision-service`, `copilot-service`, and `ml/`; Node.js (Express/Socket.IO) for `realtime-service`; and Next.js + TypeScript for client apps (`sandbox-service` isolates Playwright capture without ML deps).

**Consequences:** Leverages mature libraries per domain with clean service boundaries. Trade-off: requires polyglot linting, CI pipelines, and strict cross-language JSON Schema contracts from Phase 0.

---

## ADR-005: PostgreSQL Row-Level Security (RLS) for Defense-in-Depth Tenant Isolation

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** GuardURL enforces strict multi-tenant isolation where `tenant_id` comes solely from verified tokens or API keys in `control-plane`. Relying only on application-layer `WHERE tenant_id = ...` filters risks accidental cross-tenant leakage in `users`, `api_keys`, `scan_reports`, `feedback_labels`, or `audit_logs` if a query omits the predicate.

**Decision:** Enable and force Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) on all tenant-scoped tables using policies bound to `NULLIF(current_setting('app.tenant_id', true), '')::uuid`, with services connecting as non-superuser role `guardurl_app` and `feedback_labels` carrying `tenant_id` directly.

**Consequences:** Enforces fail-closed database isolation (unset or mismatched `app.tenant_id` yields zero rows and blocks writes). Trade-off: per-request transactions must set `app.tenant_id`, and seed/migration scripts must run as the owner role or explicitly set the session variable.

---

## ADR-006: Draft 2020-12 JSON Schema Contracts with Shared Envelope and `schema_version`

- **Status:** Accepted
- **Date:** 2026-12-09

**Context:** Per ADR-002, GuardURL runs Kafka KRaft without an external Avro Schema Registry across Java, Python, and Node/TypeScript services. Without machine-checked contracts, event payloads for `url.scan.requested`, `url.enrichment.completed`, `url.sandbox.completed`, `url.verdict.final`, `feedback.labels`, and `*.dlq` can drift between producers and consumers.

**Decision:** Author canonical Draft 2020-12 JSON Schemas in `libs/schemas/jsonschema/` requiring a shared envelope (`schema_version`, `event_id`, `tenant_id`, `url_hash`, `occurred_at`, `trace_id`), paired with strict Pydantic v2 models, generated TypeScript interfaces, and automated parity tests. Only additive backward-compatible changes are allowed within a major version.

**Consequences:** Validates contracts in CI without runtime registry infrastructure. Trade-off: breaking changes require a new major schema version (`.v2.schema.json`), and Phase 4 Java DTOs must validate against the same schemas.

---

## ADR-007: Global Redis Verdict Cache for Normalized Public URLs

- **Status:** Accepted
- **Date:** 2026-12-10

**Context:** GuardURL targets `<25ms` p99 fast-path inference latency using Redis verdict caching (`verdict:{sha256(url)}`). Because GuardURL enforces strict multi-tenancy, storing tenant-specific allow/block overrides or private policy state inside shared cache entries would risk cross-tenant leakage.

**Decision:** Keep `verdict:{sha256(url)}` global for normalized public URLs, caching only the model risk score and base threat verdict. Apply tenant-specific allowlists, blocklists, and policy overrides inside `control-plane` and `inference-service` **after** the Redis cache lookup, never inside cached values.

**Consequences:** Maximizes cross-tenant cache hit rates on widespread phishing campaigns while preserving tenant policy isolation. Trade-off: per-tenant allow/block lookups must execute outside the shared verdict key on every request.

---

## ADR-008: Proactive Partition Maintenance for `scan_reports`

- **Status:** Accepted
- **Date:** 2026-12-10

**Context:** `scan_reports` uses monthly `RANGE (created_at)` partitioning with `scan_reports_default` as a fallback. In PostgreSQL, if rows for a future month land in `scan_reports_default`, creating that month's partition later fails until rows are manually migrated, risking write disruptions and degraded query pruning.

**Decision:** Require the `analysis-workers` Postgres writer consumer to call `ensure_scan_reports_partitions()` idempotently on startup to pre-create current and upcoming monthly partitions. A scheduled partition maintenance job and an alert on any row entering `scan_reports_default` will be added in Phase 8.

**Consequences:** Prevents month-boundary partition failures in Phases 1–7 without external cron infrastructure. Trade-off: until Phase 8 scheduling and alerting are deployed, writer restarts remain the trigger for creating future monthly partitions.

---

## ADR-009: Third-Party MinIO Image Risk and S3 Revisit Plan

- **Status:** Accepted
- **Date:** 2026-12-11

**Context:** Official `minio/minio` and `minio/mc` images were removed from Docker Hub, and `quay.io/minio/minio` anonymous pulls return `401 Unauthorized`. GuardURL relies on S3-compatible storage (`screenshots`, artifacts) without switching storage engines mid-Phase 1.

**Decision:** Keep MinIO for Phase 1 local Compose using the pinned third-party community build `coollabsio/minio:RELEASE.2025-04-22T22-12-26Z` (with `amazon/aws-cli:2.24.9` for bucket init), rather than migrating now to alternatives considered such as **SeaweedFS**, **Garage**, or **RustFS**.

**Consequences:** Preserves MinIO S3 compatibility and existing Phase 1 tooling without unscheduled engine changes. Risk: third-party builds carry supply-chain and staleness risk if upstream patches stall. Revisit plan: verify image digest pinning, build MinIO from source, or evaluate migrating to SeaweedFS or Garage before Phase 8 hardening and production deployment.

---

## ADR-010: Local SQLite MLflow Tracking Backend Before Server Deployment

- **Status:** Accepted
- **Date:** 2026-12-11

**Context:** Phase 2 requires reproducible experiment tracking, artifact logging, and model registration (`guardurl-fast-path`) without adding new Docker Compose services to the Phase 1 infrastructure stack.

**Decision:** Configure MLflow with a local SQLite backend (`MLFLOW_TRACKING_URI=sqlite:///mlflow.db`) and local artifact store (`mlruns/`, gitignored) for Phase 2 experimentation, deferring a shared tracking server backed by PostgreSQL and MinIO to Phase 7 MLOps.

**Consequences:** Preserves full MLflow model registry semantics (`guardurl-fast-path`) with zero additional containers in Phase 2, and migrates cleanly later because tracking URIs are environment-driven. Trade-off: local `mlflow.db` and `mlruns/` state remains developer-local until Phase 7.

---

## ADR-011: Phase 3 Zero-Trust Token Exchange & Non-Blocking Redis Circuit Breaker

- **Status:** Accepted
- **Date:** 2026-12-13

**Context:** Until the Phase 4 Java `control-plane` launches, `inference-service` needs standalone authentication (`Bearer` JWT and `X-API-Key` SHA-256) and `<25ms` p99 resilience even if Redis Stack restarts or refuses TCP loopback connections (which stall ~2s per attempt on Windows).

**Decision:** Enforce HS256 JWT + SHA-256 API-key + RBAC scopes directly in `inference-service` via pure ASGI middleware, reject body-supplied `tenant_id` (`extra="forbid"`), log JSON asynchronously via `QueueHandler`, use non-blocking `confluent_kafka.Producer.produce()`, and wrap Redis lookups/rate limits in a 10-second half-open circuit breaker (`DEGRADED_REDIS` fallback).

**Consequences:** Meets `<25ms` p99 SLA cleanly without bypassing multi-tenant security or Phase 4 Gateway contracts. Trade-off: in-memory fallback rate limiting and local policies are per-process during Redis outages and must switch back to central Redis Stack on recovery.

---

## ADR-012: Phase 5 Slow Path — Rule-Based Aggregator, SSRF Guard and `url.vision.completed`

- **Status:** Accepted
- **Date:** 2026-12-13

**Context:** The slow path fetches attacker-chosen hosts, must join four asynchronous results, and `vision-service` had no output topic.

**Decision:** Every probe (DNS, TLS, WHOIS, browser request) passes an SSRF guard that rejects non-public addresses. The aggregator is a small deterministic rule set (`aggregator-rules-1`) over the calibrated fast-path score; every adjustment is stored in `enrichment_data.decision`. We add `url.vision.completed` (+ DLQ) so vision results reach the aggregator.

**Consequences:** Auditable and testable without training data, but the weights are engineering heuristics, not learned or validated, and must be calibrated on labelled slow-path outcomes before any accuracy claim. Aggregator state is in memory; a consumer rebalance finalizes scans after 120s with partial evidence.
