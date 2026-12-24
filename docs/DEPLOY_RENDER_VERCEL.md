# Deploying GuardURL on Render + Vercel (Before AWS)

This guide deploys GuardURL cleanly from **`https://github.com/abdullasheikdev-code/GuardURL`** onto **Render** (backend services + PostgreSQL + Redis Key Value) and **Vercel** (`apps/web-dashboard` frontend) before provisioning full AWS EKS/ECR infrastructure ([`docs/DEPLOY_AWS.md`](./DEPLOY_AWS.md)).

## Architecture Split

| Layer | Platform | Source Path | Config File |
| --- | --- | --- | --- |
| Web Dashboard (Next.js) | **Vercel** | `apps/web-dashboard` | `apps/web-dashboard/vercel.json` |
| Backend APIs + ML + Postgres + Redis | **Render** | Repo root & `services/*` | `render.yaml` |

Next.js server rewrites and route handlers in `apps/web-dashboard` proxy `/api/v1/*`, `/fastpath/*`, `/gateway/*`, `/realtime/*`, and `/copilot/*` to your Render HTTPS service URLs without exposing internal backend secrets in browser bundles.

---

## Step 1: Package ML Artifacts for Render (One-Time Pre-AWS Step)

Because `.gitignore` excludes binary ONNX/Joblib weights from Git, cloud builds on Render do not automatically contain `ml/export/model.onnx` unless attached via HTTPS bundle (`GUARDURL_ARTIFACTS_URL`) or S3 (`GUARDURL_ARTIFACTS_S3_URI`).

```powershell
python scripts/package_artifacts.py
```

1. Upload the generated `guardurl-ml-artifacts-v1.tar.gz` (~2 MB, ignored by `.gitignore`) to a **GitHub Release** on `https://github.com/abdullasheikdev-code/GuardURL/releases` (or any private HTTPS host / pre-signed URL).
2. Copy the public/signed HTTPS asset URL — you will paste it into `GUARDURL_ARTIFACTS_URL` inside Render's `guardurl-shared-secrets` environment group.

> Without `GUARDURL_ARTIFACTS_URL`, `guardurl-workbench-api` boots cleanly in `degraded` status on `/api/v1/health` (passing `/api/v1/contracts` health checks) and returns `HTTP 503` on ML scan endpoints until artifacts are linked, while `guardurl-inference-service` requires `model.onnx` + `thresholds.json` via `GUARDURL_ARTIFACTS_URL` or `GUARDURL_ARTIFACTS_S3_URI`.

---

## Step 2: Deploy Backend Stack on Render (`render.yaml`)

1. Sign in to [Render](https://dashboard.render.com) with your GitHub account (`abdullasheikdev-code`).
2. Select **New + -> Blueprint**.
3. Connect repository **`https://github.com/abdullasheikdev-code/GuardURL`** on branch **`main`**.
4. Render detects [`render.yaml`](../render.yaml) and provisions:
   - `guardurl-postgres` (Managed PostgreSQL)
   - `guardurl-redis` (Managed Key Value cache)
   - `guardurl-shared-secrets` (shared `JWT_SECRET` generated automatically + cross-service config)
   - `guardurl-inference-service` (`/healthz`)
   - `guardurl-workbench-api` (`/api/v1/contracts`)
   - `guardurl-control-plane` (`/actuator/health`)
   - `guardurl-realtime-service` (`/health`)
   - `guardurl-copilot-service` (`/healthz`)
5. Fill the prompted `sync: false` variables in Render:
   - `GUARDURL_ARTIFACTS_URL`: HTTPS URL to `guardurl-ml-artifacts-v1.tar.gz`
   - `CORS_ORIGINS` / `WORKBENCH_CORS_ORIGINS` / `REALTIME_CORS_ORIGINS`: initially `http://127.0.0.1:3000`, then update with your live `https://<your-app>.vercel.app` URL after Step 3.
   - `INFERENCE_SERVICE_URL` (on `guardurl-control-plane`): `https://guardurl-inference-service.onrender.com` (match your actual Render service hostname).
   - Optional OAuth keys (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`) when ready for production SSO.
6. Note the 5 live `https://*.onrender.com` URLs once the Blueprint deploy completes.

*(Optional PostgreSQL bootstrap: on your first deploy, apply [`infra/docker/init-db.sql`](../infra/docker/init-db.sql) table DDL cleanly to `guardurl-postgres` using the external database connection string from Render; omit superuser `CREATE ROLE` if running under Render's standard database user.)*

---

## Step 3: Deploy Next.js Frontend on Vercel

1. Sign in to [Vercel](https://vercel.com) with GitHub (`abdullasheikdev-code`).
2. Import repository **`https://github.com/abdullasheikdev-code/GuardURL`**.
3. Configure Build Settings:
   - **Framework Preset:** Next.js
   - **Root Directory:** `apps/web-dashboard`
4. Add **Environment Variables** in Vercel Project Settings (Production & Preview):

| Variable | Value (replace with your Render service URLs) |
| --- | --- |
| `GUARDURL_WORKBENCH_API_URL` | `https://guardurl-workbench-api.onrender.com` |
| `GUARDURL_INFERENCE_API_URL` | `https://guardurl-inference-service.onrender.com` |
| `GUARDURL_CONTROL_PLANE_URL` | `https://guardurl-control-plane.onrender.com` |
| `GUARDURL_REALTIME_URL` | `https://guardurl-realtime-service.onrender.com` |
| `GUARDURL_COPILOT_URL` | `https://guardurl-copilot-service.onrender.com` |

5. Deploy on Vercel.
6. Copy your live `https://<your-project>.vercel.app` domain back into Render's `CORS_ORIGINS`, `WORKBENCH_CORS_ORIGINS`, `REALTIME_CORS_ORIGINS`, `PUBLIC_WEB_ORIGIN`, and `PUBLIC_GATEWAY_ORIGIN` (`https://<your-project>.vercel.app/gateway`), then redeploy/restart the Render group.

### CLI Alternative (After Interactive Login)

```powershell
cd apps\web-dashboard
npx vercel login
npx vercel --prod
```

---

## Step 4: Next Stage -> Full AWS Promotion

Once staging validation on Render + Vercel passes, move images and storage to AWS EKS/ECR/RDS/MSK via [`docs/DEPLOY_AWS.md`](./DEPLOY_AWS.md) and [`.github/workflows/deploy-aws.yml`](../.github/workflows/deploy-aws.yml).
