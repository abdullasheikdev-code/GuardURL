# GuardURL Local Infrastructure (`infra/docker`)

This folder holds the Phase 1 local stack initialization scripts (`init-db.sql`, `create-topics.sh`) used by root [`docker-compose.yml`](../../docker-compose.yml).

## Services & Ports (Loopback `127.0.0.1` Only)

| Service | Pinned Image | Host Binding | Purpose |
| --- | --- | --- | --- |
| `postgres` | `pgvector/pgvector:0.8.1-pg17` | `127.0.0.1:${POSTGRES_PORT}` (`5434`) | PostgreSQL 17 + `pgvector` + `pgcrypto` + RLS |
| `redis` | `redis/redis-stack-server:7.4.0-v8` | `127.0.0.1:${REDIS_PORT}` (`6380`) | Verdict cache, rate limits, RedisBloom (`bf:known_bad_urls`; RedisInsight not published) |
| `kafka` | `apache/kafka:3.9.0` | `127.0.0.1:${KAFKA_PORT}` (`9092`) | Single-node Apache Kafka in KRaft mode (no ZooKeeper) |
| `minio` | `coollabsio/minio:RELEASE.2025-04-22T22-12-26Z` | `127.0.0.1:${MINIO_API_PORT}` (`9000`), `127.0.0.1:${MINIO_CONSOLE_PORT}` (`9001`) | S3-compatible object storage (`screenshots` bucket; see ADR-009) |
| `kafka-ui` *(profile `tools`)* | `provectuslabs/kafka-ui:v0.7.2` | `127.0.0.1:${KAFKA_UI_PORT}` (`8080`) | Optional Kafka browser UI (`docker compose --profile tools up -d`) |

One-shot init containers (`restart: "no"`): `postgres-init`, `redis-init`, `kafka-init`, and `minio-init` (`amazon/aws-cli:2.24.9`).

> **Port defaults:** Default host ports (`5434` for Postgres, `6380` for Redis) avoid common conflicts with local `5432`/`5433` Postgres instances and `6379` Redis instances, and all ports bind to `127.0.0.1` only. All host ports are configurable in `.env`.

> **Note on MinIO image (ADR-009):** Upstream `minio/minio` and `minio/mc` were removed from Docker Hub and `quay.io/minio/minio` returns `401 Unauthorized` on anonymous pulls, so Phase 1 pins `coollabsio/minio:RELEASE.2025-04-22T22-12-26Z` and uses `amazon/aws-cli:2.24.9` in `minio-init`. See [ADR-009](../../docs/DECISIONS.md#adr-009-third-party-minio-image-risk-and-s3-revisit-plan) for third-party risk and alternatives considered.

## Quick Usage

```bash
cp .env.example .env
# Edit .env to replace placeholder passwords if desired
make up
make ps
make seed
```

### Connecting Locally

- **PostgreSQL (admin):** `docker compose exec postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"`
- **PostgreSQL (RLS app role):** `SET ROLE guardurl_app; SET app.tenant_id = '<tenant-uuid>';`
- **Redis Stack:** `docker compose exec redis redis-cli -a "$REDIS_PASSWORD" BF.EXISTS bf:known_bad_urls https://example.com`
- **Kafka topics:** `docker compose exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:29092 --list`
- **MinIO Console:** `http://127.0.0.1:9001` (sign in using `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY` from `.env`)

### Running Integration Tests Locally

Docker Compose integration tests are excluded from GitHub Actions CI (`pytest -m "not integration"`) and run locally against the running stack:

```bash
pip install -r tests/requirements-infra.txt
make up
make seed
make test-infra
```

## Windows / WSL Troubleshooting

1. **`docker: command not found` inside WSL 2:** Open **Docker Desktop -> Settings -> Resources -> WSL Integration** and enable integration for your Ubuntu distro, then restart WSL (`wsl --shutdown`).
2. **Line endings (`\r\n`) on `.sh` / `.sql`:** Ensure LF endings are preserved (`.gitattributes` enforces `eol=lf`). If `create-topics.sh` fails with `/usr/bin/env: 'bash\r'`, run `git checkout -- infra/docker/create-topics.sh`.
3. **Use `127.0.0.1` instead of `localhost`:** On WSL2, `localhost` sometimes resolves to IPv6 `::1` while Docker Desktop binds host ports on IPv4 `127.0.0.1`. `.env.example` uses `127.0.0.1` across all endpoints.
4. **Resetting local volumes:** Run `make reset-db` to reset the `public` schema, or `docker compose down -v` to wipe all named volumes cleanly.
