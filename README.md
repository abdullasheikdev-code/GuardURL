# GuardURL

GuardURL is a multi-tenant, real-time phishing and malicious URL detection platform designed for browser-level prevention and Security Operations Center (SOC) triage. Incoming URLs are evaluated on a sub-40ms end-to-end control-plane budget using a fast path backed by RedisBloom (`bf:known_bad_urls`), Redis verdict caching, vectorized lexical feature extraction, and LightGBM running on ONNX Runtime (`<25ms` p99 at `inference-service`).

When a URL hits a cache miss or lands in an uncertain confidence band (`0.30–0.70`), GuardURL dispatches it asynchronously over Apache Kafka (KRaft) to a slow path that performs WHOIS/TLS/DNS enrichment and SHAP attribution (`analysis-workers`), isolated Playwright DOM and screenshot capture (`sandbox-service` -> MinIO), and CLIP ViT-B/32 visual brand matching against `pgvector` (`vision-service`). Final verdicts are persisted to PostgreSQL 17, streamed per tenant via `realtime-service` to the Next.js SOC dashboard and Manifest V3 browser extension, and paired with analyst feedback, MLflow retraining, Evidently drift monitoring, and an advisory `copilot-service` RAG assistant.

## Architecture Summary

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the authoritative system blueprint.

- **Fast Path (sync):** Client -> `control-plane` (Spring Boot 3: JWT/OAuth2, SHA-256 API keys, Redis sliding-window rate limits, RBAC) -> `inference-service` (RedisBloom -> Redis `verdict:{sha256(url)}` -> lexical features + LightGBM/ONNX).
- **Slow Path (async via Kafka KRaft + JSON Schema):** `url.scan.requested` -> `analysis-workers` (WHOIS/TLS/DNS/SHAP) -> `url.enrichment.completed` -> `sandbox-service` (Playwright -> MinIO) -> `url.sandbox.completed` -> `vision-service` (CLIP ViT-B/32 vs pgvector) -> `url.verdict.final` -> `realtime-service` (Socket.IO per-tenant rooms) + Postgres writer.
- **Data Layer:** PostgreSQL 17 (JSONB + GIN, partitioned `scan_reports`, `pgvector` HNSW), Redis Stack (cache, rate limits, RedisBloom), MinIO, Apache Kafka (KRaft).
- **Feedback & Copilot:** Analyst labels (`feedback_labels`, `feedback.labels`) feed MLflow retraining, Evidently drift checks, ONNX hot-reload, and advisory RAG via `copilot-service`.

## Repository Map

| Path | Purpose | Tech Stack | Owner Phase |
| --- | --- | --- | --- |
| [`apps/web-dashboard`](apps/web-dashboard/README.md) | SOC UI (live feed, SHAP breakdown) | Next.js (App Router), TS, Tailwind | Phase 6 |
| [`apps/browser-extension`](apps/browser-extension/README.md) | Pre-click URL interception | Manifest V3, TypeScript | Phase 6 |
| [`services/control-plane`](services/control-plane/README.md) | Auth, RBAC, API keys, rate limiting, routing | Java, Spring Boot 3 | Phase 4 |
| [`services/inference-service`](services/inference-service/README.md) | Fast-path `<25ms` ONNX scoring & Redis/Bloom | Python, FastAPI, ONNX Runtime | Phase 3 |
| [`services/analysis-workers`](services/analysis-workers/README.md) | WHOIS/TLS/DNS, SHAP, Postgres writer | Python, Kafka consumers | Phase 5 |
| [`services/sandbox-service`](services/sandbox-service/README.md) | Isolated DOM & screenshot capture to MinIO | Playwright | Phase 5 |
| [`services/vision-service`](services/vision-service/README.md) | CLIP brand impersonation matching | Python, PyTorch, FastAPI | Phase 5 |
| [`services/realtime-service`](services/realtime-service/README.md) | Per-tenant WebSocket/SSE verdict fan-out | Node.js, Express, Socket.IO | Phase 6 |
| [`services/copilot-service`](services/copilot-service/README.md) | Advisory RAG analyst assistant | Python, FastAPI, LangGraph, pgvector | Phase 7 |
| [`ml/`](ml/README.md) | Data, lexical features, models, training, ONNX export, monitoring | Python, LightGBM, PyTorch, MLflow, Evidently | Phases 2 & 7 |
| [`libs/schemas`](libs/schemas/README.md) | JSON Schema / Pydantic / TS event contracts | JSON Schema, Pydantic v2, TS | Phase 1 |
| [`infra/`](infra) | Docker Compose init scripts, K8s/KEDA, OTel configs | Docker, PostgreSQL, Kafka, Helm | Phases 1 & 8 |
| [`scripts/`](scripts/seed.py) | Operational scripts (idempotent demo seed) | Python | Phase 1+ |
| [`tests/`](tests) | Schema parity, Compose integration, k6 & E2E suites | pytest, k6 | Phases 1, 3 & 8 |
| [`docs/`](docs/ARCHITECTURE.md) | Architecture blueprint, ADRs, conventions, threat model | Markdown | Phases 0 & 8 |
| [`.github/workflows/`](.github/workflows) | CI lint, schema parity tests, secrets scan | GitHub Actions | Phase 0+ |
| [`docker-compose.yml`](docker-compose.yml) | Local Postgres+pgvector, Redis Stack, Kafka KRaft, MinIO | Docker Compose | Phase 1 |

## Quickstart

### Available Now (Phases 0–1)

```bash
# 1. Create local environment file from placeholder template
cp .env.example .env

# 2. Start PostgreSQL 17 + pgvector, Redis Stack, Kafka (KRaft), and MinIO
make up
make ps

# 3. Seed demo tenant, ADMIN user, and SHA-256 API key (printed once)
make seed

# 4. Run schema/model parity tests (no Docker needed) and full infra suite
make test
make test-infra

# 5. Lint and check targets
make help
make lint
pre-commit run --all-files

# 6. Phase 2 ML fixture tests & pipeline (see ml/README.md for URLHAUS_AUTH_KEY setup)
ml\.venv\Scripts\python.exe -m pytest -v tests/ml
ml\.venv\Scripts\python.exe -m ml.data.ingest
ml\.venv\Scripts\python.exe -m ml.data.split
ml\.venv\Scripts\python.exe -m ml.training.train_fast
ml\.venv\Scripts\python.exe -m ml.export.export_onnx

# 7. Start Phase 3 Zero-Trust Fast-Path Service (127.0.0.1:8001) & Run Unit/Benchmark Suites
services\inference-service\.venv\Scripts\python.exe -m pytest -v -m "not integration" tests\inference
$env:PYTHONPATH = "services/inference-service;libs/schemas/python"
services\inference-service\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir services/inference-service --host 127.0.0.1 --port 8001 --no-access-log
services\inference-service\.venv\Scripts\python.exe tests\inference\bench_fastpath.py --url http://127.0.0.1:8001 --concurrency 1 --requests 200

# 8. Interactive Phases 0-3 Dark Bento SOC Platform & Video Studio (see apps/web-dashboard/README.md)
ml\.venv\Scripts\python.exe -m uvicorn scripts.workbench_api:app --host 127.0.0.1 --port 8000
npm --prefix apps/web-dashboard install
npm --prefix apps/web-dashboard run build
npm --prefix apps/web-dashboard run start
```

*(See [infra/docker/README.md](infra/docker/README.md) for `127.0.0.1`-only port variables in `.env` — default `POSTGRES_PORT=5434`, `REDIS_PORT=6380`, `KAFKA_PORT=9092`, `MINIO_API_PORT=9000`, `MINIO_CONSOLE_PORT=9001` — connection strings, `--profile tools` Kafka UI, and Windows/WSL troubleshooting.)*

### Coming in Later Phases

1. Start `control-plane` (Java), slow-path workers (`analysis-workers`, `sandbox-service`, `vision-service`), `realtime-service`, `copilot-service`, and production Edge/K8s *(available from Phases 4–9)*.

## Build Phase Checklist

- [x] Phase 0: Foundation — repo scaffold, conventions, CI skeleton
- [x] Phase 1: Infra & schemas — Docker Compose, Postgres DDL, Redis Stack, Kafka KRaft, event schemas
- [x] Phase 2: Data & ML core — lexical features, LightGBM ONNX, MLflow
- [x] Phase 3: Fast path — FastAPI inference, caching, zero-trust auth, load benchmark & `k6` script
- [x] Phase 4: Control plane — Spring Boot JWT/OAuth2, RBAC, SHA-256 API keys, RLS onboarding, feedback Kafka producer & luxury SOC dashboard
- [x] Phase 5: Slow path — enrichment (DNS/TLS/registration age), SHAP, aggregator, Postgres writer, sandbox + vision handlers (unit-tested with fakes; Kafka/DB/browser/CLIP runtime not yet verified)
- [x] Phase 6: Frontend & edge — realtime-service (Socket.IO + SSE per-tenant fan-out), live SOC feed + explainability UI, MV3 browser extension (unit-tested & built unpacked; Kafka consumer in standby while Docker is offline)
- [x] Phase 7: MLOps & copilot — SciPy PSI/KS drift monitor, Champion vs Char-MLP Neural challenger gate in MLflow, RAG Security Copilot (`copilot-service`), & strategic SaaS tiers (`evidently`/`torch`/pgvector Postgres live DB offline locally)
- [x] Phase 8: Scale & hardening — Kubernetes + KEDA (`kubectl kustomize` validated), OpenTelemetry + Prometheus + Grafana configs, `k6` `<40ms` SLA suite, live E2E security suite (`p99 = 20.88ms`), & STRIDE [threat model](docs/THREAT_MODEL.md) (`k6`/cluster apply not run locally)
- [x] Phase 9: Showcase — complete multi-page Next.js SaaS UI (`/`, `/batch`, `/trust`), [engineering brief](docs/INTERVIEW.md), & [demo walkthrough script](docs/DEMO_SCRIPT.md)

## Honest limitations

- **Threat Intelligence API Credentials:** Public zero-key probes execute live out of the box when internet egress is permitted (pinned-IP DNS resolution + Cloudflare/Google DoH records, pinned-IP TLS certificate validation, HTTPS RDAP registry lookups with Port-43 WHOIS fallback, pinned-IP redirect inspection, live OpenPhish community feed refresh, and public `crt.sh` Certificate Transparency queries). Optional commercial/keyed providers (`URLHAUS_AUTH_KEY`, `PHISHTANK_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY` in `.env`) report explicit `NOT_CONFIGURED` status and reduce `verification_coverage` rather than fabricating threat intel or claiming full commercial coverage until keys are supplied.
- **Load testing (`k6` vs Python loopback):** Grafana `k6` (`tests/k6/fast_path_load.js`) is included and authored against the Phase 3 API, but the `k6` binary is not installed on the local Windows host, so measured throughput/latency comes from `tests/inference/bench_fastpath.py` (`8.30 ms` HTTP p99 at `C=1`, `254 rps`; single-worker Windows Uvicorn hits `36.88 ms` HTTP p99 under `C=4` cold compute saturation until multi-worker Linux/K8s deployment in Phase 8).
- **Live Compose Integration:** Unit test suites and local workbench browser flows ran with Redis Stack offline on `127.0.0.1:6380` (exercising the 10s circuit-breaker `fallback-mode`); `tests/inference/test_integration_inference.py` and `tests/infra` verify real PostgreSQL + Redis Stack + Kafka when `docker compose up -d --wait` is running.
- **Browser Sandbox Capture:** Public untrusted DOM/screenshot capture and CLIP logo matching remain fail-closed (`UNAVAILABLE`) unless `SANDBOX_ISOLATION_VERIFIED=true` in an isolated runtime.
- **ML Training Limitations:** See [`ml/export/model_card.md`](ml/export/model_card.md) for Tranco bare-domain bias, Common Crawl domain concentration (`351` domains), thin temporal holdout span, and val-to-test FPR calibration shift.
