# GuardURL Engineering & System Design Showcase Brief

- **Owner Phase:** Phase 9 (Showcase & Final Documentation)
- **System:** Real-time, multi-tenant phishing and malicious URL detection engine split across a sub-40ms fast path and an asynchronous Kafka slow path.

## Measured Engineering Metrics (Verified Against Held-Out Data & Live Stack)

| Layer | Metric | Measured Result | Honest Context |
| --- | --- | --- | --- |
| **ONNX Runtime CPU** | Single-row inference | `p50 = 0.0284 ms`, `p99 = 0.0960 ms` | Measured on 16-core Intel CPU (`export_summary.json`), `17,661` test rows parity diff `1.66e-7` (< `1e-5`). |
| **Inference Fast Path (`:8001`)** | HTTP loopback (`C=1`, 200 req) | `p99 = 8.30 ms`, `254 rps` | Measured via `tests/inference/bench_fastpath.py`; Redis offline triggers 10s circuit-breaker fallback. |
| **Control Plane E2E (`:8085 -> :8001`)** | 25 Keep-Alive scans | Client `p50 = 15.69 ms`, `p99 = 20.88 ms` (`server p99 = 8.98 ms`) | Well below the `<40 ms p99` budget; verified by `tests/e2e/test_phase8_e2e_security.py`. |
| **Champion Fast Model** | Unseen test split (`6,000` sample / `17,661` full) | PR-AUC `0.98866`, ROC-AUC `0.98606`, Recall@0.1%FPR `0.48816` | Registered-domain group split + Platt calibration chosen over isotonic (`max_slope=330,429.4`) to keep float32 ONNX parity `< 1e-5`. |
| **Neural Challenger Ensemble** | Hybrid Char-MLP + LightGBM | PR-AUC `0.99200`, Recall@0.1%FPR `0.78321` (+29.5 pts) | Trains on CPU in `4.17s`; staged as `READY_FOR_SHADOW_CANARY` (MLflow run `b30bff23422c43b5ac6f13be192fae00`). |
| **Drift Watchdog** | `val.parquet` vs `test.parquet` (`4,000` rows) | Score PSI `0.135173`, `18` stable / `6` monitor / `1` alert | Logged to MLflow (`guardurl-drift-monitoring`) via SciPy KS & PSI. |

## Core Architecture Trade-Offs
1. **PostgreSQL + pgvector vs. Mongo + Qdrant + ClickHouse (`ADR-001`):** Consolidates relational RBAC, partitioned `scan_reports`, GIN JSONB enrichment, and HNSW `vector(512)` similarity inside one ACID engine backed by Row-Level Security (`app.tenant_id`).
2. **Draft 2020-12 JSON Schema vs. Avro Registry (`ADR-002`):** Eliminates a Schema Registry container in v1 while proving Python Pydantic v2 + TypeScript parity across 67 automated schema contract assertions.
3. **Synchronous Fast Path vs. Async Slow Path (`ADR-003`):** Prevents WHOIS/TLS/Chromium tail latency from blocking pre-click browser protection by routing `0.30–0.70` uncertain links asynchronously via Kafka keyed by `<tenant_id>:<url_hash>`.
4. **Java + Python + Node Role Split (`ADR-004`):** Uses Spring Boot 3 for security/auth/rate-limits, FastAPI/LightGBM/ONNX/PyTorch for ML & investigation, and Node/Express/Socket.IO for persistent WebSocket/SSE tenant fan-out.
5. **Advisory-Only Copilot (`services/copilot-service`):** Separates generative/RAG assistance from deterministic policy enforcement (`advisory_only=true`, `overrides_verdict=false`), preventing prompt injection from disabling phishing blocks.

## Honest Operational Limits Disclosed
- Live Docker Compose integration (PostgreSQL 17, Redis Stack, Kafka KRaft, MinIO), Chromium Playwright screenshots, and PyTorch/CLIP ViT-B/32 GPU execution are unit-tested and manifest-ready (`kubectl kustomize infra/k8s` validated), while local desktop runs exercise SQLite MLflow, `LocalWorkspaceStore`, SciPy drift, and CPU Char-MLP because Docker Desktop and GPU CUDA wheels are offline locally.
- Training dataset constraints are documented in [ml/export/model_card.md](ml/export/model_card.md) (Tranco bare-domain bias, Common Crawl concentration across 351 domains).
