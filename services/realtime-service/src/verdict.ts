export type VerdictType = "BENIGN" | "SUSPICIOUS" | "PHISHING" | "MALICIOUS" | "UNKNOWN";

/**
 * Matches libs/schemas/jsonschema/url.verdict.final.v1.schema.json.
 */
export interface UrlVerdictFinalEvent {
  schema_version: string;
  event_id: string;
  tenant_id: string;
  url_hash: string;
  occurred_at: string;
  trace_id: string;
  scan_id: string;
  raw_url: string;
  normalized_host: string;
  verdict: VerdictType;
  risk_score: number;
  scan_stage: "FINAL";
  lexical_features: Record<string, unknown>;
  enrichment_data: Record<string, unknown>;
  shap_explanation: Record<string, unknown>;
  screenshot_s3_key: string | null;
  matched_brand: string | null;
}

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const SEMVER_V1_RE = /^1\.\d+\.\d+$/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|\+00:00)$/;
const VERDICTS = new Set<VerdictType>(["BENIGN", "SUSPICIOUS", "PHISHING", "MALICIOUS", "UNKNOWN"]);
const ALLOWED_KEYS = new Set([
  "schema_version",
  "event_id",
  "tenant_id",
  "url_hash",
  "occurred_at",
  "trace_id",
  "scan_id",
  "raw_url",
  "normalized_host",
  "verdict",
  "risk_score",
  "scan_stage",
  "lexical_features",
  "enrichment_data",
  "shap_explanation",
  "screenshot_s3_key",
  "matched_brand",
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Validates an incoming payload against the url.verdict.final v1 contract.
 * Returns null if valid, or a list of validation errors.
 */
export function validateVerdictFinalEvent(payload: unknown): string[] | null {
  if (!isPlainObject(payload)) {
    return ["payload must be a JSON object"];
  }
  const errors: string[] = [];

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_KEYS.has(key)) {
      errors.push(`unexpected property: ${key}`);
    }
  }
  if (typeof payload.schema_version !== "string" || !SEMVER_V1_RE.test(payload.schema_version)) {
    errors.push("schema_version must match 1.x.y");
  }
  if (typeof payload.event_id !== "string" || !UUID_RE.test(payload.event_id)) {
    errors.push("event_id must be a UUID");
  }
  if (typeof payload.tenant_id !== "string" || !UUID_RE.test(payload.tenant_id)) {
    errors.push("tenant_id must be a UUID");
  }
  if (typeof payload.url_hash !== "string" || !SHA256_RE.test(payload.url_hash)) {
    errors.push("url_hash must be a 64-char lowercase hex SHA-256");
  }
  if (typeof payload.occurred_at !== "string" || !UTC_ISO_RE.test(payload.occurred_at)) {
    errors.push("occurred_at must be a UTC ISO-8601 timestamp");
  }
  if (typeof payload.trace_id !== "string" || payload.trace_id.length < 1 || payload.trace_id.length > 128) {
    errors.push("trace_id must be 1..128 chars");
  }
  if (typeof payload.scan_id !== "string" || !UUID_RE.test(payload.scan_id)) {
    errors.push("scan_id must be a UUID");
  }
  if (typeof payload.raw_url !== "string" || payload.raw_url.length < 1 || payload.raw_url.length > 4096) {
    errors.push("raw_url must be 1..4096 chars");
  }
  if (typeof payload.normalized_host !== "string" || payload.normalized_host.length < 1 || payload.normalized_host.length > 255) {
    errors.push("normalized_host must be 1..255 chars");
  }
  if (typeof payload.verdict !== "string" || !VERDICTS.has(payload.verdict as VerdictType)) {
    errors.push("verdict must be one of BENIGN, SUSPICIOUS, PHISHING, MALICIOUS, UNKNOWN");
  }
  if (typeof payload.risk_score !== "number" || !Number.isFinite(payload.risk_score) || payload.risk_score < 0 || payload.risk_score > 1) {
    errors.push("risk_score must be a finite number between 0 and 1");
  }
  if (payload.scan_stage !== "FINAL") {
    errors.push("scan_stage must be FINAL");
  }
  if (!isPlainObject(payload.lexical_features)) {
    errors.push("lexical_features must be an object");
  }
  if (!isPlainObject(payload.enrichment_data)) {
    errors.push("enrichment_data must be an object");
  }
  if (!isPlainObject(payload.shap_explanation)) {
    errors.push("shap_explanation must be an object");
  }
  if (payload.screenshot_s3_key !== null && (typeof payload.screenshot_s3_key !== "string" || payload.screenshot_s3_key.length < 1)) {
    errors.push("screenshot_s3_key must be null or non-empty string");
  }
  if (payload.matched_brand !== null && (typeof payload.matched_brand !== "string" || payload.matched_brand.length < 1)) {
    errors.push("matched_brand must be null or non-empty string");
  }
  return errors.length > 0 ? errors : null;
}
