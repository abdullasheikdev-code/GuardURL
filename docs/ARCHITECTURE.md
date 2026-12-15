GUARDURL: REAL-TIME PHISHING & MALICIOUS URL DETECTION ENGINE
FINAL ARCHITECTURE BLUEPRINT (v1.0)
=================================================================

DESIGN PRINCIPLES
- Latency targets (stated in README, measured with k6):
    * <25ms p99 at inference-service (fast path)
    * <40ms p99 end to end through the control plane
- FAST PATH: RedisBloom -> Redis cache -> vectorized lexical
  features -> LightGBM (ONNX Runtime).
- SLOW PATH (async via Kafka): SHAP, char-CNN, WHOIS/TLS/DNS,
  Playwright sandbox, CLIP brand matching.
- Lean data layer: PostgreSQL (JSONB + pgvector) + Redis Stack
  + MinIO + Kafka (KRaft). No Mongo, ClickHouse, Qdrant, or
  Schema Registry in v1.
- Each stack has a distinct role:
    Java (Spring Boot)  = security/control plane
    Python (FastAPI)    = ML, inference, workers, vision, RAG
    Node (Express)      = realtime gateway (MERN-style layer)
    Next.js + TS        = SOC dashboard

-----------------------------------------------------------------
1. ARCHITECTURE & REQUEST FLOW
-----------------------------------------------------------------
 1. Client (extension / SOC dashboard / external API)
    -> control-plane (Spring Boot 3): JWT/OAuth2, SHA-256 API
       keys, Redis sliding-window rate limit, tenant resolution,
       RBAC, routing
 2. FAST PATH
    -> RedisBloom (known-bad) -> Redis cache verdict:{sha256(url)}
    -> inference-service (lexical features + LightGBM/ONNX)
    -> immediate verdict + risk score
 3. SLOW PATH (Kafka)
    -> scores 0.30-0.70 or cache misses publish url.scan.requested
    -> analysis-workers: DNS/WHOIS/TLS + SHAP attribution
       -> publishes url.enrichment.completed
    -> sandbox-service: isolated Playwright DOM + screenshot
       -> MinIO (no ML dependencies, egress limited to target)
       -> publishes url.sandbox.completed
    -> vision-service: consumes only url.sandbox.completed, runs
       CLIP embeddings vs pgvector brand index (reads screenshots
       from MinIO)
    -> aggregator consumer inside analysis-workers emits final
       verdict to url.verdict.final, persisted in Postgres by the
       writer consumer in analysis-workers
 4. REALTIME PUSH
    -> realtime-service (Node/Express/Socket.IO) consumes
       url.verdict.final -> per-tenant rooms -> dashboard + extension
 5. FEEDBACK & MLOPS LOOP
    -> analyst labels -> feedback_labels + feedback.labels topic
    -> MLflow retraining + Evidently drift monitoring
    -> ONNX model hot-reload in inference-service

SERVICES (7 backend deployables + 2 clients)
 control-plane       Spring Boot 3   Auth, RBAC, API keys, rate
                                     limit, tenant CRUD, audit, routing
 inference-service   FastAPI         <25ms ONNX scoring, Redis/Bloom
 analysis-workers    Python/Kafka    WHOIS, TLS, DNS, SHAP, verdict
                                     aggregator, Postgres writer
 sandbox-service     Playwright      Isolated capture only
 vision-service      PyTorch/FastAPI CLIP brand matching
 realtime-service    Node/Express    WebSocket/SSE fan-out
 copilot-service     FastAPI         RAG analyst assistant (pgvector
                                     + LangGraph); assists, never
                                     overrides verdicts
 web-dashboard       Next.js/TS      SOC UI (Tailwind, live feed,
                                     SHAP breakdown)
 browser-extension   MV3/TS          Pre-click URL interception

-----------------------------------------------------------------
2. TECH STACK
-----------------------------------------------------------------
Data       PostgreSQL 17 (JSONB + GIN), pgvector (HNSW),
           Redis Stack (cache, rate limits, RedisBloom),
           MinIO (screenshots, artifacts; local Compose pins
           coollabsio/minio — see ADR-009)
Streaming  Apache Kafka (KRaft), JSON events validated against
           Draft 2020-12 JSON Schemas (shared envelope +
           schema_version), DLQ per topic
ML & CV    scikit-learn, LightGBM, PyTorch (char-CNN, CLIP ViT-B/32),
           ONNX Runtime (fast path), SHAP (slow path), MLflow,
           Evidently AI
GenAI      RAG over MITRE ATT&CK, threat intel, past scans
Security   OAuth2/JWT, RBAC, hashed API keys, PostgreSQL RLS
           (guardurl_app role), sandbox isolation (gVisor/
           Firecracker-ready), Vault-ready secrets, STRIDE
Infra      Docker Compose (local), Kubernetes (HPA + KEDA on Kafka
           lag), Helm, GitHub Actions, Prometheus/Grafana,
           OpenTelemetry, k6

-----------------------------------------------------------------
3. DATABASE & KAFKA DESIGN
-----------------------------------------------------------------
PostgreSQL (non-superuser role: guardurl_app; FORCE RLS on
tenant-scoped tables keyed on current_setting('app.tenant_id', true))
  tenants           id, name, slug,
                    plan_tier ('free'|'pro'|'enterprise'),
                    is_active, created_at
  users             id, tenant_id, email, password_hash,
                    oauth_provider,
                    role ('ADMIN'|'ANALYST'|'VIEWER')
  api_keys          id, tenant_id, key_prefix, key_hash (SHA-256),
                    scopes[], rate_limit_rpm, expires_at, revoked_at
  scan_reports      id, tenant_id, url_hash, raw_url, normalized_host,
                    verdict ('BENIGN'|'SUSPICIOUS'|'PHISHING'|'MALICIOUS'|'UNKNOWN'),
                    risk_score,
                    scan_stage ('FAST_PATH'|'ENRICHMENT'|'SANDBOX'|'FINAL'),
                    lexical_features (JSONB),
                    enrichment_data (JSONB + GIN),
                    shap_explanation (JSONB), screenshot_s3_key,
                    created_at, updated_at
                    -> PK (id, created_at), PARTITION BY RANGE
                       (created_at), monthly + DEFAULT partition
  feedback_labels   id, tenant_id, scan_id, scan_created_at,
                    analyst_id,
                    true_label ('BENIGN'|'PHISHING'|'MALICIOUS'),
                    notes, exported_for_training
  brand_embeddings  id, brand_name, official_domain,
                    embedding vector(512) (HNSW cosine index)
  audit_logs        id, tenant_id, actor_id, action,
                    target_resource, metadata (JSONB), created_at

REDIS
  verdict:{sha256(url)}     global cached verdict JSON for normalized
                            public URLs (TTL by risk tier; tenant
                            allow/block lists applied after lookup)
  rl:{tenant}:{key_prefix}  sliding-window rate-limit counter
  bf:known_bad_urls         RedisBloom filter

KAFKA (keyed by tenant_id + url_hash; shared envelope:
schema_version, event_id, tenant_id, url_hash, occurred_at, trace_id)
  url.scan.requested        inference-service -> analysis-workers
                            [scan_id, raw_url, normalized_host,
                             verdict, risk_score, scan_stage,
                             lexical_features]
  url.enrichment.completed  analysis-workers -> sandbox-service
                            [scan_id, raw_url, normalized_host,
                             scan_stage, enrichment_data,
                             shap_explanation]
  url.sandbox.completed     sandbox-service -> vision-service,
                            analysis-workers (aggregator)
                            [scan_id, raw_url, normalized_host,
                             scan_stage, screenshot_s3_key,
                             dom_s3_key, http_status]
  url.vision.completed      vision-service -> analysis-workers
                            (aggregator)   [added in Phase 5]
                            [scan_id, raw_url, normalized_host,
                             matched_brand, official_domain,
                             similarity, is_official_domain]
                            (no scan_stage: avoids a new enum value)
  url.verdict.final         analysis-workers (aggregator) ->
                            realtime-service, analysis-workers
                            (Postgres writer)
                            [scan_id, raw_url, normalized_host,
                             verdict, risk_score, scan_stage,
                             lexical_features, enrichment_data,
                             shap_explanation, screenshot_s3_key,
                             matched_brand]
  feedback.labels           control-plane -> ML retraining
                            [feedback_id, scan_id, analyst_id,
                             true_label, notes, exported_for_training]
  *.dlq                     any consumer -> retry / alerting
                            [source_topic, original_payload, error,
                             attempt_count, failed_at]

PHASE 5 RESOLUTIONS
- url.vision.completed was created in Phase 5 (JSON Schema, Pydantic
  model, TypeScript type, `.dlq` topic, 6 partitions, 7-day retention).
  vision-service still consumes only url.sandbox.completed.
- The aggregator joins in memory inside analysis-workers. Kafka keying
  (tenant_id:url_hash) keeps one scan on one partition; a rebalance
  loses in-flight state, so scans older than 120s are finalized with
  the evidence available (decision.complete = false).
- Aggregator rules are explicit heuristics (aggregator-rules-1), not
  trained coefficients; every adjustment is stored in
  enrichment_data.decision for audit.
- Phase 5 verification limits: Kafka/Postgres/MinIO integration, the
  Playwright capture and CLIP embedding were NOT run (Docker offline,
  Chromium/torch not installed). They are covered by unit tests with
  injected fakes only.

-----------------------------------------------------------------
4. MONOREPO STRUCTURE (root = workspace folder)
-----------------------------------------------------------------
guardurl/
├── apps/
│   ├── web-dashboard/          # Next.js (App Router) + TS + Tailwind
│   └── browser-extension/      # Manifest V3 + TypeScript
├── services/
│   ├── control-plane/          # Spring Boot 3 (auth, RBAC, keys, gateway)
│   ├── inference-service/      # FastAPI + ONNX Runtime
│   ├── analysis-workers/       # Kafka consumers (WHOIS/TLS/DNS/SHAP/writer)
│   ├── sandbox-service/        # Isolated Playwright capture
│   ├── vision-service/         # CLIP brand matcher
│   ├── realtime-service/       # Node/Express/Socket.IO
│   └── copilot-service/        # RAG analyst assistant
├── ml/
│   ├── data/                   # ingestion, domain/time splits, DVC
│   ├── features/               # shared lexical feature library
│   ├── models/                 # LightGBM + char-CNN
│   ├── training/               # pipelines + MLflow
│   ├── export/                 # ONNX export + quantization
│   └── monitoring/             # Evidently drift checks
├── libs/
│   └── schemas/                # JSON Schema / Pydantic event contracts
├── infra/
│   ├── docker/                 # init-db.sql, multi-stage Dockerfiles
│   ├── k8s/                    # Deployments, HPA, KEDA ScaledObjects
│   └── observability/          # Prometheus, Grafana, OTel configs
├── tests/                      # k6 load (<25ms p99) + E2E
├── docs/                       # ADRs, STRIDE threat model
├── .github/workflows/          # CI/CD, tests, container scan
└── docker-compose.yml          # (Phase 1) Postgres+pgvector, Redis
                                # Stack, Kafka KRaft, MinIO

-----------------------------------------------------------------
5. BUILD ORDER
-----------------------------------------------------------------
 0. Foundation: repo scaffold, conventions, CI skeleton
 1. Infra & schemas: Compose, Postgres DDL, Redis Stack, Kafka,
    event schemas
 2. Data & ML core: lexical features + LightGBM ONNX + MLflow
 3. Fast path: FastAPI inference + caching + k6 results
 4. Control plane: Spring Boot JWT/OAuth2, RBAC, API keys,
    rate limiting
 5. Slow path: Kafka workers (WHOIS/TLS/DNS/SHAP) + sandbox
    + vision-service
 6. Frontend & edge: realtime-service, Next.js SOC dashboard
    (live feed + SHAP UI), MV3 extension
 7. MLOps & copilot: MLflow registry, Evidently drift monitor,
    pgvector RAG assistant
 8. Scale & hardening: Kubernetes + KEDA, OpenTelemetry,
    k6 load tests, threat model
 9. Showcase: README, demo video, deployed demo, interview doc
