# GuardURL GitHub & AWS Deployment Guide

## 1. Repository on GitHub

Tracked cleanly on:
- `https://github.com/abdullasheikdev-code/GuardURL.git` (`main`)

> **Note:** `ml/export/model.onnx` and `ml/data/processed/urls.parquet` are DVC-tracked and gitignored. Sync `ml/export` and `ml/models` to S3 before or right after provisioning AWS infrastructure.

---

## 1B. Fastest Zero-Install Provisioning via AWS CloudShell + Terraform

Full AWS infrastructure IaC lives in [infra/terraform/](../infra/terraform/README.md) (VPC, Security Group, S3 artifacts bucket, IAM Instance Profile + SSM, Ubuntu 24.04 EC2, Elastic IP, Caddy HTTPS/HTTP proxy, and Docker Compose production bootstrap). Run directly inside **AWS Console -> CloudShell**:

```bash
git clone https://github.com/abdullasheikdev-code/GuardURL.git
cd GuardURL/infra/terraform
terraform init
terraform apply
```

Then upload your local `ml/export/` and `ml/models/` folders via **AWS S3 Console** into the `artifacts_s3_uri` printed by Terraform, connect to the instance via **AWS Systems Manager -> Session Manager**, and run:
```bash
cd /opt/guardurl
sudo ./scripts/fetch_artifacts_s3.sh
sudo docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build --wait
```

---

## 2. Upload Trained Model Artifacts to AWS S3

From your workspace after Phase 2 training/export:
```bash
aws s3 sync ml/export s3://<your-guardurl-artifacts-bucket>/guardurl/export
aws s3 sync ml/models s3://<your-guardurl-artifacts-bucket>/guardurl/models
```

---

## 3. Production Hardening Checklist (Mandatory Before Public Exposure)

1. Generate strong, unique credentials in `.env` or AWS Secrets Manager:
   - `JWT_SECRET` (at least 32 random bytes, non-placeholder)
   - `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, `REDIS_PASSWORD`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`
2. Disable local quick-demo personas:
   ```env
   GUARDURL_ENV=production
   INFERENCE_ALLOW_DEMO_AUTH=false
   ```
3. Configure real OAuth2/OIDC providers (`GOOGLE_CLIENT_ID`/`SECRET`, `GITHUB_CLIENT_ID`/`SECRET`, or `OKTA_ISSUER`/`CLIENT_ID`/`SECRET`) and public origins (`CORS_ORIGINS`, `PUBLIC_WEB_ORIGIN`, `PUBLIC_GATEWAY_ORIGIN`).

---

## 4. Deploy Option A — AWS EC2 Single-Host Production Stack (Fastest)

Provision an Ubuntu 24.04 EC2 instance (`t3.xlarge` or `m6i.xlarge` recommended for JVM + Python + Node + Kafka) with Docker + Docker Compose v2 behind an HTTPS Application Load Balancer (or Caddy/Nginx TLS termination -> port `3000`):

```bash
git clone https://github.com/<your-github-username>/guardurl.git
cd guardurl
export GUARDURL_ARTIFACTS_S3_URI=s3://<your-guardurl-artifacts-bucket>/guardurl
./scripts/fetch_artifacts_s3.sh

cp .env.example .env
# Edit .env: set strong secrets, GUARDURL_ENV=production, INFERENCE_ALLOW_DEMO_AUTH=false, real OAuth/CORS origins

docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build --wait
```

---

## 5. Deploy Option B — AWS ECR + Amazon EKS (`infra/k8s/`)

1. Configure GitHub repository secrets & variables:
   - Secrets: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
   - Variables: `AWS_REGION` (e.g. `us-east-1`), `GUARDURL_ARTIFACTS_S3_URI`, optional `EKS_CLUSTER_NAME`
2. Trigger `.github/workflows/deploy-aws.yml` (`workflow_dispatch`) or push a release tag (`v0.9.0`).
3. Provision Kubernetes secrets in namespace `guardurl`:
   ```bash
   kubectl create namespace guardurl --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n guardurl create secret generic guardurl-secrets \
     --from-literal=jwt-secret="<STRONG_32B_SECRET>" \
     --from-literal=postgres-password="<RDS_OR_PG_PASSWORD>"
   ```
4. Apply [infra/k8s/kustomization.yaml](infra/k8s/kustomization.yaml) (alongside managed AWS RDS PostgreSQL+pgvector, ElastiCache Redis Stack / Redis, MSK Kafka, and S3).
