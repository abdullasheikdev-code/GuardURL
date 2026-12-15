# GuardURL Control Plane (`services/control-plane`)

**Owner phase:** Phase 4 (Implemented)  
**Tech:** Java 21 (bytecode release) / Spring Boot 3.4.5, Spring Security, OAuth2 Resource Server, JDBC PostgreSQL + RLS, Redis Stack Lua rate limiter, Spring Kafka

## Purpose

Security edge and multi-tenant governance gateway standing in front of `inference-service`:

- **Authentication & Onboarding:** PostgreSQL Argon2id email/password login (`POST /api/v1/auth/login`), self-serve enterprise organization registration creating tenant + ADMIN + initial SHA-256 `gurl_live_*` key (`POST /api/v1/auth/register`), OAuth2/OIDC SSO exchange (`POST /api/v1/auth/oauth2/exchange`), API-key/demo exchange (`POST /api/v1/auth/session`), and session introspection (`GET /api/v1/auth/me`).
- **Tenant Isolation & RLS:** Never reads `tenant_id` from request payloads (`spring.jackson.deserialization.fail-on-unknown-properties=true`). All tenant-scoped queries execute under `SET LOCAL ROLE guardurl_app` with `set_config('app.tenant_id', ?, true)`.
- **RBAC & Rate Limiting:** Enforces `ADMIN` / `ANALYST` / `VIEWER` scopes (`scan:write`, `policy:write`, `feedback:write`, `admin:bloom`, `admin:model`, `tenant:admin`) plus Redis `rl:{tenant}:{key_prefix}` sliding-window rate limits with a 10-second circuit breaker fallback.
- **Gateway & Feedback:** Routes URL checks and policy requests to Phase 3 `inference-service` with verified internal JWTs and records analyst ground-truth feedback to `feedback_labels` + Kafka topic `feedback.labels` (and `feedback.labels.dlq` on failure).

## Run & Test

```bash
cd services/control-plane
./mvnw -B checkstyle:check test
./mvnw -B spring-boot:run
```
