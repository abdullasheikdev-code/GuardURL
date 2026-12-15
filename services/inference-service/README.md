# inference-service

- **Purpose:** Fast-path (`<25ms` p99 SLA) URL scoring service checking RedisBloom (`bf:known_bad_urls`), global Redis verdict cache (`verdict:{sha256(url)}`), extracting 25 deterministic offline lexical features (`guardurl_features`), running calibrated LightGBM via ONNX Runtime (`CPUExecutionProvider`), enforcing post-cache tenant allow/block policies (ADR-007), and asynchronously dispatching uncertain/cache-miss scans to Kafka `url.scan.requested` (with `.dlq` fallback).
- **Owner Phase:** Phase 3 (Fast path)
- **Tech:** Python 3.11, FastAPI, Uvicorn, ONNX Runtime, Redis Stack (`redis.asyncio`), Apache Kafka (`confluent-kafka`), PyJWT + Argon2 + PostgreSQL API key verification, Prometheus metrics (`prometheus-client`)
- **Status:** Implemented in Phase 3.

## Endpoints & Zero-Trust Auth

Every protected endpoint requires a verified `Authorization: Bearer <HS256 JWT>` or `X-API-Key: <raw_api_key>` (hashed with SHA-256 and checked against Redis cache + PostgreSQL `api_keys`). `tenant_id` is **always resolved from the verified credential** (`extra="forbid"` rejects client-supplied `tenant_id` in JSON bodies with HTTP `422`).

| Method & Path | Scope / Role | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Liveness check |
| `GET /readyz` | Public | Model, Redis Stack, RedisBloom, and Kafka readiness |
| `GET /metrics` | Public | Prometheus histograms/counters (`guardurl_inference_latency_ms`) |
| `POST /v1/auth/session` | Public (credential exchange) | Exchange `X-API-Key`, Argon2 `email+password`, or enabled local `demo_profile` for HS256 JWT |
| `GET /v1/auth/me` | Authenticated | Return resolved `tenant_id`, role, scopes, and quota |
| `POST /v1/scan` | `scan:write` | Score single URL (`RedisBloom -> Redis -> ONNX -> ADR-007 Policy -> Kafka`) |
| `POST /v1/scan/batch` | `scan:write` | Vectorized batch ONNX scoring for up to 128 URLs |
| `GET /v1/policy/lists` | `policy:read` | List tenant-scoped `ALLOW`/`BLOCK` host/URL-hash overrides |
| `POST /v1/policy/lists` | `policy:write` | Add/update tenant-scoped `ALLOW`/`BLOCK` override |
| `DELETE /v1/policy/lists/{field}` | `policy:write` | Remove tenant-scoped override |
| `GET /v1/telemetry/fastpath` | `scan:read` | Rolling SLA latency stats & recent redacted events scoped by `tenant_id` |
| `GET /v1/telemetry/stream` | `scan:read` | Tenant-scoped SSE live scan event stream |
| `POST /v1/admin/bloom` | `ADMIN` | Seed normalized malicious URL into `bf:known_bad_urls` |
| `POST /v1/admin/model/reload` | `ADMIN` | Atomic hot-reload of `ml/export/model.onnx` and `thresholds.json` |

## Setup & Run Locally (PowerShell / Bash)

```powershell
# 1. Create virtualenv & install pinned dependencies + workspace packages
C:\Users\sheik\AppData\Local\Programs\Python\Python311\python.exe -m venv services\inference-service\.venv
services\inference-service\.venv\Scripts\python.exe -m pip install -r services\inference-service\requirements.txt
services\inference-service\.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .\ml\features -e .\libs\schemas

# 2. Run unit suite (no Docker required)
services\inference-service\.venv\Scripts\python.exe -m pytest -v -m "not integration" tests\inference

# 3. Run service locally on 127.0.0.1:8001
$env:PYTHONPATH = "services/inference-service;libs/schemas/python"
services\inference-service\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir services/inference-service --host 127.0.0.1 --port 8001 --no-access-log

# 4. Run pooled HTTP latency benchmark
services\inference-service\.venv\Scripts\python.exe tests\inference\bench_fastpath.py --url http://127.0.0.1:8001 --concurrency 1 --requests 200

# 5. Run k6 load script (when Grafana k6 is installed)
k6 run tests/k6/fast_path_load.js
```

## Measured Latency Results (2026-12-13, Windows CPU 16-core Host)

- **Pytest unit suite (`tests/inference/test_unit_inference.py`):** `8 passed, 1 deselected` (Redis outage circuit-breaker, ADR-007 isolation, RBAC `401`/`403`/`422`/`429`, Kafka `url.scan.requested` & DLQ parity, `<25ms` p99 SLA).
- **Live TCP loopback benchmark (`bench_fastpath.py`, `CONCURRENCY=1, N=200`):** `254.24 rps`, HTTP round-trip `p50=3.47 ms`, `p95=6.59 ms`, `p99=8.30 ms` (`<25ms` SLA **PASS**); internal service compute `p50=0.80 ms`, `p99=2.23 ms`.
- **Single-worker Windows saturation (`bench_fastpath.py`, `CONCURRENCY=4, N=400`, all ONNX misses, Redis down):** `216.37 rps`, internal compute `p50=1.33 ms`, `p99=3.09 ms`, HTTP round-trip `p50=18.17 ms`, `p99=36.88 ms` (queuing on 1 Python process; use `--workers 4+` in Linux/Kubernetes Phase 8 alongside Redis Stack caching).
