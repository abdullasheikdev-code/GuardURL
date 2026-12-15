# Engineering Conventions

These conventions apply across every GuardURL phase and service. `docs/ARCHITECTURE.md` remains the authoritative source of truth for service names, Kafka topics, database tables, and directory layout.

---

## 1. Branch Naming

Use the format:

```text
phase-<N>/<short-name>
```

- `N` matches the build phase (`0` through `9`) from `docs/ARCHITECTURE.md`.
- `short-name` is lowercase kebab-case (`2–4` words).
- Examples: `phase-0/foundation`, `phase-1/infra-schemas`, `phase-3/fast-path-inference`.

---

## 2. Commit Messages (Conventional Commits)

Follow [Conventional Commits v1.0.0](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <imperative summary>
```

- Allowed `<type>` values: `feat`, `fix`, `docs`, `chore`, `ci`, `build`, `refactor`, `test`, `perf`.
- Recommended scopes match folder/service names: `control-plane`, `inference`, `workers`, `sandbox`, `vision`, `realtime`, `copilot`, `dashboard`, `extension`, `ml`, `schemas`, `infra`, `ci`, `docs`.
- Keep the subject line under 72 characters in imperative mood (e.g., `feat(inference): add redis bloom pre-check`).

---

## 3. Adding an Architecture Decision Record (ADR)

1. Open `docs/DECISIONS.md` and copy the ADR template to the bottom with the next sequential number (`ADR-005`, `ADR-006`, ...).
2. State the **Context**, **Decision**, and **Consequences** concisely (under 150 words per entry unless complex trade-offs demand a table).
3. Include the ADR update in the same PR (or a dedicated design PR) before implementing code that alters data stores, Kafka topics, or cross-service boundaries.
4. Update `docs/ARCHITECTURE.md` only when explicitly approved and documented alongside the ADR.

---

## 4. Definition of Done (Per Phase)

A phase is not complete until every item below is true:

1. **Architecture alignment:** All service names, Kafka topics, Redis keys, and table names match `docs/ARCHITECTURE.md`.
2. **Code quality & lint:** `make lint` and `pre-commit run --all-files` pass with zero errors.
3. **Tests:** Unit, schema/contract, and integration/load tests required for the phase pass (`make test` from Phase 1+).
4. **Security & isolation:** No secrets committed (`gitleaks` clean), tenant isolation verified, and `.env.example` updated for any new configuration keys.
5. **Documentation:** Relevant service `README.md`, `README.md` phase checklist, and `docs/` entries are up to date, and the PR template checklist is completed.

---

## 5. Multi-Tenancy & `tenant_id` Rule

- **`tenant_id` MUST always come from the authenticated token or credential** (JWT/OAuth2 claims or SHA-256 API key lookup in `control-plane`).
- **NEVER read, trust, or accept `tenant_id` from a request body, query parameter, or client-supplied header** from untrusted callers.
- `control-plane` resolves `tenant_id` once at the edge, propagates it internally across service headers and Kafka message keys (`tenant_id + url_hash`), and downstream services/queries (`scan_reports`, `audit_logs`, `users`, `api_keys`, Socket.IO tenant rooms) must filter strictly by that resolved `tenant_id`.

---

## 6. Logging Rules

1. **Structured JSON logs only** in all backend services (`control-plane`, Python services, `realtime-service`) with standard fields where available: `timestamp`, `level`, `service`, `trace_id`, `tenant_id`, `scan_id`, `message`.
2. **Never log URLs containing credentials:** Strip or redact URL userinfo (`https://user:pass@host`) and sensitive query parameters (`token`, `key`, `secret`, `password`, `auth`, `code`) before writing any log line. Log `url_hash` (`sha256(url)`) and `normalized_host` by default; avoid logging raw full URLs outside redacted/restricted audit fields.
3. **Never log secrets or PII:** Never log JWTs, OAuth tokens, raw API keys, passwords, `JWT_SECRET`, `MINIO_SECRET_KEY`, or database connection strings containing passwords.
