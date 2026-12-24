# GuardURL

> **Official Repository:** [`https://github.com/abdullasheikdev-code/GuardURL`](https://github.com/abdullasheikdev-code/GuardURL) (`abdullasheikdev-code`)

GuardURL is a multi-tenant, real-time phishing, brand-impersonation, and malicious URL threat-intelligence platform designed for pre-click browser prevention and enterprise Security Operations Center (SOC) triage. Incoming URLs are evaluated on a sub-40ms end-to-end control-plane budget using a fast path backed by RedisBloom (`bf:known_bad_urls`), Redis verdict caching, vectorized lexical feature extraction (`ml/features`), domain-component safeguards, and calibrated LightGBM on ONNX Runtime (`<25ms` p99 at `inference-service`).

When a URL hits a cache miss or enters **Live Deep Verification** (`POST /api/v1/deep-scan`), GuardURL performs SSRF-pinned DNS resolution (multi-source OS DNS + UDP + persistent keep-alive DoH), pinned TLS certificate validation, direct authoritative RDAP / WHOIS registration lookup, hop-by-hop redirect + passive HTTP security inspection, and 6 zero-key active threat-intelligence feeds (`openphish`, `phishing_db`, `spamhaus_dbl`, `cert_transparency`, `otx_alienvault`, `phishstats`) plus `abuse.ch` Feodo C2 IP correlation and optional keyed providers (`urlhaus`, `phishtank`, `google_safe_browsing`, `virustotal`). Initial Deep Verification delivers in `< 1s` with non-blocking background completion.

Verdicts flow into PostgreSQL 17 (with tenant RLS policies across `threat_graph`, `file_intelligence`, and `soc_cases`), stream per-tenant over `realtime-service` (Socket.IO + SSE) to the corporate Next.js SOC Dashboard (**Incoming Link Verdicts**, **Why GuardURL Made This Decision** forensic dossier, **Threat Hub**, **Analytics**, **Bulk Audit**, and **AI Copilot**), and power the Manifest V3 Browser Extension.

---

## Architecture & Repository Map

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DEPLOY_RENDER_VERCEL.md](docs/DEPLOY_RENDER_VERCEL.md), [docs/DEPLOY_AWS.md](docs/DEPLOY_AWS.md), and [infra/terraform/README.md](infra/terraform/README.md).

| Path | Purpose | Tech Stack | Owner Phase |
| --- | --- | --- | --- |
| [`apps/web-dashboard`](apps/web-dashboard/README.md) | Corporate SOC UI (Scanner, Live Threat Feed, Threat Hub, Copilot, Bulk Audit, Governance) | Next.js 15, TS, Tailwind | Phases 6 & 9 |
| [`apps/browser-extension`](apps/browser-extension/README.md) | Pre-click URL, download & channel interception | Manifest V3, TypeScript | Phases 6 & 9 |
| [`services/control-plane`](services/control-plane/README.md) | Auth, OAuth2/OIDC, RBAC, API keys, rate limiting, routing | Java 21, Spring Boot 3 | Phase 4 |
| [`services/inference-service`](services/inference-service/README.md) | Fast-path `<25ms` ONNX scoring, redirect unwrapping & Redis/Bloom | Python, FastAPI, ONNX Runtime | Phase 3 |
| [`services/analysis-workers`](services/analysis-workers/README.md) | SSRF-pinned DNS/TLS/RDAP/redirect/TI probes, Threat Graph, SOC Hunting, Risk Aggregator | Python, Kafka consumers | Phase 5 |
| [`services/file-analyzer`](services/file-analyzer/README.md) | PDF, Office macro, EICAR & PE static attachment intelligence | Python, pypdf, oletools, pefile | Stage 8 |
| [`services/sandbox-service`](services/sandbox-service/README.md) | Isolated Playwright DOM, form-action & screenshot inspection | Python, Playwright | Phase 5 |
| [`services/vision-service`](services/vision-service/README.md) | CLIP visual brand matching & OCR prompt-injection sanitizer | Python, PyTorch, OpenCV, FastAPI | Phase 5 |
| [`services/realtime-service`](services/realtime-service/README.md) | Per-tenant WebSocket/SSE verdict stream (`url.verdict.final`) | Node.js, Express, Socket.IO | Phase 6 |
| [`services/copilot-service`](services/copilot-service/README.md) | Evidence-grounded RAG Security Copilot | Python, FastAPI, LangGraph | Phase 7 |
| [`scripts/`](scripts/workbench_api.py) | Unified ML Workbench API (`:8000`) & seeding (`seed.py`) | Python, FastAPI, SHAP, MLflow | Phases 2–9 |
| [`ml/`](ml/README.md) | Lexical feature library, ONNX export, ensemble models, drift monitor & Benchmark Lab | Python, LightGBM, PyTorch, MLflow | Phases 2 & 7 |
| [`libs/schemas`](libs/schemas/README.md) | Strict JSON Schema / Pydantic / TS contracts | JSON Schema, Pydantic v2, TS | Phase 1 |
| [`infra/`](infra) | Dockerfiles, PostgreSQL migrations (`002`–`004`), Terraform AWS stack, K8s/KEDA, OTel | Docker, Terraform, K8s, Grafana | Phases 1 & 8 |
| [`tests/`](tests) | Schema parity, ML, inference, slowpath security/SSRF, copilot & E2E suites | pytest, node:test, k6 | Phases 1–9 |
| [`.github/workflows/`](.github/workflows) | CI lint/test parity, dependency audit & ECR/EKS deploy workflow | GitHub Actions | Phase 0+ |
| [`docker-compose.prod.yml`](docker-compose.prod.yml) | Full-stack production Compose overlay (`127.0.0.1` loopback + internal DNS) | Docker Compose | Phase 8 |

---

## Full-Stack Production Deployment

### Option 1: Vercel + Render Blueprint (Fastest Cloud Deploy Before AWS)

Deploy the Next.js frontend on **Vercel** (`apps/web-dashboard`) and all backend services + PostgreSQL + Redis on **Render** (`render.yaml`), strictly linked to `https://github.com/abdullasheikdev-code/GuardURL`. See [docs/DEPLOY_RENDER_VERCEL.md](docs/DEPLOY_RENDER_VERCEL.md).

### Option 2: Docker Compose Production Stack (Single-Host / EC2)

```bash
git clone https://github.com/abdullasheikdev-code/GuardURL.git
cd GuardURL
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, REDIS_PASSWORD, MINIO_SECRET_KEY, and 32B+ JWT_SECRET

docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build --wait
```

### Option 3: AWS Provisioning (Terraform + S3 + ECR/EKS)

Full cloud provisioning is documented in [docs/DEPLOY_AWS.md](docs/DEPLOY_AWS.md) and [infra/terraform/README.md](infra/terraform/README.md).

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
