# copilot-service

- **Purpose:** Authenticated RAG analyst assistant querying MITRE ATT&CK patterns, GuardURL response playbooks, and tenant-scoped scan history; explains risks and remediation checklists clearly while never overriding security verdicts.
- **Owner Phase:** Phase 7 (MLOps & copilot)
- **Tech:** Python, FastAPI, scikit-learn cosine vector index, optional PostgreSQL `pgvector` RLS lookup
- **Default Port:** `127.0.0.1:8095`

## Security Rules
- `tenant_id` comes **only** from the verified HS256 JWT (`Authorization: Bearer ...`); unknown fields including forged `tenant_id` in JSON bodies are rejected (`422`).
- Always returns `advisory_only: true` and `overrides_verdict: false`.
- URL credentials are scrubbed before logging.

## Commands
```powershell
ml\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir services/copilot-service --host 127.0.0.1 --port 8095
```
