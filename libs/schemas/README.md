# schemas

- **Purpose:** Shared Draft 2020-12 JSON Schema contracts, Pydantic v2 models, and generated TypeScript types for all GuardURL Kafka events (`url.scan.requested`, `url.enrichment.completed`, `url.sandbox.completed`, `url.verdict.final`, `feedback.labels`, and `*.dlq`).
- **Owner Phase:** Phase 1 (Infra & contracts)
- **Tech:** JSON Schema (Draft 2020-12), Python (Pydantic v2, `jsonschema`), TypeScript
- **Status:** Event contracts implemented in Phase 1 (consumed by services starting in Phase 3+).

## Versioning Rule

- **Additive changes only within a major version (`1.x.y`):**
  - Within major version `1` (`schema_version` matching `^1\.\d+\.\d+$`), only additive, backward-compatible changes are allowed (for example, adding a new **optional** field or loosening documentation).
  - Removing or renaming required fields, narrowing types, changing enum meanings, or adding new **required** fields is a **breaking change** and requires incrementing the major version (`2.0.0`) and adding a new `.v2.schema.json` file alongside `.v1.schema.json` during migration.

## Kafka Key & Topic Mapping

All events MUST be published with Kafka record key `<tenant_id>:<url_hash>` (`tenant_id + url_hash`) to guarantee per-tenant/URL ordering.

| Topic | Schema File | Pydantic Model |
| --- | --- | --- |
| `url.scan.requested` | `jsonschema/url.scan.requested.v1.schema.json` | `UrlScanRequestedEvent` |
| `url.enrichment.completed` | `jsonschema/url.enrichment.completed.v1.schema.json` | `UrlEnrichmentCompletedEvent` |
| `url.sandbox.completed` | `jsonschema/url.sandbox.completed.v1.schema.json` | `UrlSandboxCompletedEvent` |
| `url.verdict.final` | `jsonschema/url.verdict.final.v1.schema.json` | `UrlVerdictFinalEvent` |
| `feedback.labels` | `jsonschema/feedback.labels.v1.schema.json` | `FeedbackLabelsEvent` |
| `*.dlq` | `jsonschema/dlq.envelope.v1.schema.json` | `DlqEnvelopeEvent` |

## TypeScript Generation

TypeScript interfaces in `typescript/index.ts` are generated from `jsonschema/*.v1.schema.json` and committed to the repository so Node/Web services can import them without extra build setup:

```bash
python3 libs/schemas/scripts/generate_ts.py
```

CI and `tests/infra/test_schemas_parity.py` verify that `typescript/index.ts` stays in sync with `generate_ts.py`.
