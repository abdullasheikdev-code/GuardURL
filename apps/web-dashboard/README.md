# web-dashboard

- **Purpose:** GuardURL SOC Dark Bento Platform & Interactive Studio (Phases 0–3): authenticates against Phase 3 `inference-service` (`HS256 JWT`, `X-API-Key` SHA-256, `Argon2`), streams live HTML5 `<video>` pipeline motion visuals (`ThreatCinemaStudio`), enforces ADR-007 tenant policy isolation + RBAC probes (`401`/`403`/`422`), renders Phase 2 SHAP/ROC/PR/Bootstrap analytics, and inspects Phase 1 PostgreSQL/Redis/Kafka schemas & Phase 0 ADRs.
- **Owner Phase:** Phase 6 (Phases 0–3 Dark Bento + Auth + Video Studio preview live)
- **Tech:** Next.js 15 (App Router), React 19, TypeScript (strict), Tailwind CSS v4, Lucide Icons, backed by `services/inference-service` (`:8001`) + `scripts/workbench_api.py` (`:8000`)

## Local Run

```powershell
# Terminal 1: Start Phase 2 Workbench telemetry/SHAP API bridge (:8000)
ml\.venv\Scripts\python.exe -m uvicorn scripts.workbench_api:app --host 127.0.0.1 --port 8000

# Terminal 2: Start Phase 3 Zero-Trust Fast-Path Inference Service (:8001)
$env:PYTHONPATH = "services/inference-service;libs/schemas/python"
services\inference-service\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir services/inference-service --host 127.0.0.1 --port 8001 --no-access-log

# Terminal 3: Build and run Next.js Dark Bento UI (:3000)
npm --prefix apps/web-dashboard install
npm --prefix apps/web-dashboard run build
npm --prefix apps/web-dashboard run start
```

Open `http://127.0.0.1:3000`.
