# realtime-service

- **Purpose:** Real-time WebSocket (Socket.IO) and Server-Sent Events (SSE) gateway consuming `url.verdict.final` from Kafka and fanning out verdicts strictly to per-tenant rooms (`tenant:<tenant_id>`) for the SOC dashboard and browser extension.
- **Owner Phase:** Phase 6 (Frontend & edge)
- **Tech:** Node.js, Express, Socket.IO, KafkaJS, TypeScript
- **Default Port:** `127.0.0.1:8090`

## Security & Tenant Isolation
- `tenant_id` is **always** derived from the verified HS256 JWT (`JWT_SECRET`), never from request bodies or query strings.
- Cross-tenant broadcasts are impossible by design: each Socket.IO socket joins `tenant:<principal.tenant_id>`, each SSE stream is keyed by `principal.tenant_id`, and `POST /api/v1/publish` rejects any `tenant_id` mismatch with HTTP `403`.
- URL credentials and sensitive query parameters are redacted before structured JSON logging.

## Endpoints
- `GET /health` — service status, Kafka mode (`connected` | `standby`), and delivery counters.
- `GET /api/v1/feed` — recent verdicts (up to 50) for the authenticated tenant.
- `GET /api/v1/events` — authenticated Server-Sent Events (`text/event-stream`) for the tenant.
- `POST /api/v1/publish` — authenticated local verdict relay (validates against `url.verdict.final` v1 contract).
- `WS /socket.io` — authenticated Socket.IO namespace (`auth: { token }`).

## Commands
```bash
npm --prefix services/realtime-service install
npm --prefix services/realtime-service test
npm --prefix services/realtime-service run start
```
