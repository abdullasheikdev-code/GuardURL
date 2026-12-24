export type Verdict = "ALLOW" | "UNCERTAIN_SLOW_PATH" | "BLOCK";

export type UnifiedVerdict =
  | "BLOCKED"
  | "SUSPICIOUS"
  | "VERIFICATION_INCOMPLETE"
  | "SAFE_TO_VISIT";

export interface ShapContribution {
  feature: string;
  value: number;
  shap_value: number;
  direction: "malicious" | "benign";
  description: string;
}

export interface FeatureValueItem {
  index: number;
  name: string;
  value: number;
  description: string;
}

export interface ScanRequestPayload {
  url: string;
  allow_threshold?: number;
  block_threshold?: number;
  uncertain_band_source?: "recommended" | "architecture";
}

export interface ScanResponsePayload {
  input_url: string;
  normalized_url: string | null;
  registered_domain: string;
  url_hash: string;
  redirect_unwrapped?: boolean;
  wrapper_host?: string | null;
  trusted_root_domain?: boolean;
  brand_risk_tier?: string;
  safeguard_note?: string | null;
  is_prohibited_internal?: boolean;
  raw_onnx_prob: number;
  calibrated_prob: number;
  allow_threshold: number;
  block_threshold: number;
  uncertain_band_source: string;
  verdict: Verdict;
  unified_verdict?: UnifiedVerdict;
  verdict_reason?: string;
  threat_risk_score?: number;
  evidence_confidence?: number;
  verification_coverage?: number;
  confidence_explanation?: string;
  model_version?: string | number;
  detection_layers?: Array<Record<string, unknown>>;
  route_target: string;
  latency_ms: {
    feature_extraction: number;
    onnx_inference: number;
    shap_attribution: number;
    total_fast_path: number;
  };
  shap_base_value: number;
  top_shap_contributions: ShapContribution[];
  features: FeatureValueItem[];
  kafka_event_preview: Record<string, unknown> | null;
  kafka_event_valid: boolean;
}

export interface ThresholdOperatingSuite {
  pr_auc: number;
  roc_auc: number;
  brier_score: number;
  fpr_0_1pct: {
    threshold: number;
    recall: number;
    precision: number;
    actual_fpr: number;
  };
  fpr_1_0pct: {
    threshold: number;
    recall: number;
    precision: number;
    actual_fpr: number;
  };
}

export interface ModelMetricBundle {
  unweighted: ThresholdOperatingSuite;
  reweighted_1pct_prior: ThresholdOperatingSuite;
  confusion_matrix_at_block: number[][];
  confusion_matrix_at_allow: number[][];
  uncertain_share_arch_030_070: number;
  uncertain_share_recommended: number;
}

export interface BootstrapMetricCI {
  mean: number;
  ci_low: number;
  ci_high: number;
}

export interface OperatingPointStats {
  threshold: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  tpr: number;
  fpr: number;
  precision_raw: number;
  precision_1pct_prior: number;
}

export interface OperatingPointSummary {
  rows: number;
  malicious: number;
  benign: number;
  at_block: OperatingPointStats;
  at_allow: OperatingPointStats;
  uncertain_share_allow_block: number;
  uncertain_share_arch_030_070: number;
}

export interface TopFpDomainItem {
  registered_domain: string;
  fp_count: number;
}

export interface RankedShapItem {
  feature: string;
  mean_abs_shap: number;
}

export interface ErrorExampleRow {
  url: string;
  source: string;
  registered_domain: string;
  prob: number;
  url_length: number;
  path_length: number;
  subdomain_depth: number;
  suspicious_keywords: number;
  brand_hits: number;
}

export interface AdrEntry {
  id: string;
  title: string;
  status: string;
  date: string;
  context: string;
  decision: string;
  consequences: string;
}

export interface ChecklistItem {
  phase: number;
  title: string;
  done: boolean;
}

export interface OverviewPayload {
  branch: string;
  mlflow: {
    tracking_uri: string;
    experiment_name: string;
    registered_model_name: string;
    latest_version: number | null;
    run_id: string | null;
    run_status: string | null;
    artifacts: string[];
  };
  data_sources: Array<{
    name: string;
    feed_url: string;
    license: string;
    collected_date: string;
    raw_rows: number;
    cleaned_rows: number;
  }>;
  cleaning_audit: Record<string, number>;
  export_summary: {
    parity_rows: number;
    max_prob_diff: number;
    max_calibrated_prob_diff: number;
    latency: {
      hardware: {
        platform: string;
        machine: string;
        processor: string;
        cpu_count: number;
        onnxruntime_version: string;
        provider: string;
      };
      single_row_ms: { iterations: number; p50: number; p99: number };
      batch_256_ms: {
        batch_size: number;
        iterations: number;
        p50: number;
        p99: number;
        per_url_p50: number;
      };
    };
  };
  evaluation_report: {
    seed: number;
    feature_version: string;
    split_counts: {
      train: { rows: number; malicious: number };
      val: { rows: number; malicious: number };
      test: { rows: number; malicious: number };
    };
    best_params: Record<string, unknown>;
    metrics: Record<string, ModelMetricBundle>;
    hard_benign_view: {
      rows: number;
      malicious: number;
      benign_commoncrawl_cdx: number;
      models: Record<string, ModelMetricBundle>;
    };
    domain_bootstrap_95ci: {
      iterations: number;
      unique_domains_resampled: number;
      models: Record<
        string,
        {
          pr_auc: BootstrapMetricCI;
          recall_0_1pct_fpr: BootstrapMetricCI;
          recall_1_0pct_fpr: BootstrapMetricCI;
        }
      >;
      comparison_full_vs_baseline_at_0_1pct_fpr: {
        mean_diff: number;
        ci_low: number;
        ci_high: number;
        p_value_two_sided: number;
        full_significantly_better_95pct: boolean;
      };
    };
    threshold_audit: {
      val_operating_point: OperatingPointSummary;
      test_operating_point: OperatingPointSummary;
      val_vs_test_shift: {
        val: Record<string, number>;
        test: Record<string, number>;
      };
    };
    fp_concentration: {
      block_threshold: number;
      total_test_fps: number;
      total_commoncrawl_fps: number;
      top5_commoncrawl_fp_sum: number;
      top5_commoncrawl_fp_share: number;
      top5_domains: TopFpDomainItem[];
    };
    thresholds: {
      feature_version: string;
      calibration: {
        method: string;
        coef?: number;
        intercept?: number;
        val_brier_uncalibrated: number;
        val_brier_isotonic: number;
        val_brier_platt: number;
        max_isotonic_slope: number;
        selected_method: string;
        selection_reason: string;
      };
      architecture_default_uncertain_band: [number, number];
      recommended_uncertain_band: [number, number];
      active_uncertain_band: [number, number];
      uncertain_band_source: string;
      block_threshold: number;
      allow_threshold: number;
      block_derivation: string;
      target_block_precision_1pct: number;
      realistic_prior: number;
      target_allow_recall: number;
      uncertain_share_test_arch_030_070: number;
      uncertain_share_test_recommended: number;
    };
    shap_top_features: RankedShapItem[];
    no_tld_shap_top_features: RankedShapItem[];
    error_analysis: {
      top_false_positives: ErrorExampleRow[];
      top_false_negatives: ErrorExampleRow[];
      per_source: Record<
        string,
        { count: number; label: number; mean_prob: number; recall_at_allow?: number; fpr_at_block?: number }
      >;
    };
  };
  model_card_markdown: string;
  decisions: AdrEntry[];
  checklist: ChecklistItem[];
}

export interface InfraServiceStatus {
  id: string;
  name: string;
  image: string;
  host: string;
  port: number;
  status: "UP" | "DOWN";
  latency_ms: number | null;
  detail: string;
}

export interface InfraTableInfo {
  name: string;
  scope: string;
  details: string;
}

export interface InfraStatusPayload {
  services: InfraServiceStatus[];
  tables: InfraTableInfo[];
  redis_keys: string[];
  minio_bucket: string;
}

export interface ContractTopicItem {
  topic: string;
  file_name: string;
  title: string;
  schema: Record<string, unknown>;
  sample_payload: Record<string, unknown>;
}

export interface ContractValidationResult {
  topic: string;
  valid: boolean;
  errors: string[];
  model_name: string;
}

export interface AuthPrincipal {
  tenant_id: string;
  tenant_slug: string;
  tenant_name?: string;
  plan_tier?: "free" | "pro" | "enterprise" | string;
  user_id?: string;
  actor_id: string;
  role: "ADMIN" | "ANALYST" | "VIEWER";
  scopes: string[];
  rate_limit_rpm: number;
}

export interface AuthSessionResponse {
  access_token: string;
  token_type: "Bearer";
  expires_at_epoch: number;
  auth_method?: string;
  initial_api_key?: string | null;
  principal: AuthPrincipal;
}

export interface TenantProfile {
  id: string;
  name: string;
  slug: string;
  plan_tier: "free" | "pro" | "enterprise" | string;
  is_active: boolean;
  created_at: string;
}

export interface TenantMemberSummary {
  id: string;
  email: string;
  oauth_provider: string | null;
  role: "ADMIN" | "ANALYST" | "VIEWER" | string;
}

export interface ApiKeySummary {
  id: string;
  key_prefix: string;
  scopes: string[];
  rate_limit_rpm: number;
  expires_at: string | null;
  revoked_at: string | null;
  active: boolean;
}

export interface TenantWorkspaceSummary {
  tenant: TenantProfile;
  members: TenantMemberSummary[];
  api_keys: ApiKeySummary[];
}

export interface CreatedApiKeyResponse {
  id: string;
  key_prefix: string;
  raw_key: string;
  scopes: string[];
  rate_limit_rpm: number;
  expires_at: string;
}

export interface AuditLogItem {
  id: string;
  tenant_id: string;
  actor_id: string;
  action: string;
  target_resource: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface FeedbackRecordResponse {
  feedback_id: string;
  scan_id: string;
  true_label: "BENIGN" | "PHISHING" | "MALICIOUS" | string;
  notes: string | null;
  kafka_status: string;
  occurred_at: string;
}

export interface FastPathScanResponse {
  scan_id: string;
  trace_id: string;
  tenant_id: string;
  tenant_slug: string;
  normalized_url: string;
  normalized_host: string;
  url_hash: string;
  redirect_unwrapped?: boolean;
  wrapper_host?: string | null;
  trusted_root_domain?: boolean;
  brand_risk_tier?: "high" | "medium" | "low" | "none" | string;
  safeguard_note?: string | null;
  verdict: Verdict;
  global_verdict: Verdict;
  unified_verdict?: UnifiedVerdict;
  verdict_reason?: string;
  threat_risk_score?: number;
  risk_tier?: string;
  risk_tier_label?: string;
  evidence_confidence?: number;
  verification_coverage?: number;
  infra_checks_completed?: number;
  infra_checks_total?: number;
  threat_feeds_checked?: number;
  threat_feeds_total?: number;
  threat_feeds_pct?: number;
  confidence_explanation?: string;
  checks_completed?: string[];
  checks_unavailable?: string[];
  is_prohibited_internal?: boolean;
  policy_override: "TENANT_ALLOWLIST" | "TENANT_BLOCKLIST" | "SSRF_BLOCK" | null;
  policy_match: string | null;
  cache_tier: "BLOOM_HIT" | "REDIS_HIT" | "ONNX_COMPUTE" | "SSRF_GUARD";
  redis_available: boolean;
  bloom_hit: boolean;
  raw_onnx_prob: number;
  calibrated_prob: number;
  allow_threshold: number;
  block_threshold: number;
  model_version: string | number;
  feature_version: string;
  control_plane_ms?: number;
  latency_ms: {
    redis_pipeline: number;
    feature_extraction: number;
    onnx_inference: number;
    kafka_enqueue: number;
    total: number;
  };
  slow_path_dispatch: {
    dispatched: boolean;
    reason: string;
    topic: string | null;
    event_id: string | null;
    kafka_key: string | null;
    error: string | null;
    event_preview: Record<string, unknown> | null;
  };
  lexical_features: Record<string, number> | null;
}

export interface TelemetryEventRow {
  scan_id: string;
  trace_id: string;
  timestamp_epoch: number;
  tenant_id: string;
  tenant_slug: string;
  normalized_host: string;
  url_hash: string;
  cache_tier: string;
  verdict: string;
  policy_override: string | null;
  calibrated_prob: number;
  latency_ms: number;
  kafka_dispatched: boolean;
  rate_limit_remaining: number;
}

export interface FastPathTelemetryPayload {
  service: string;
  sla_target_ms: number;
  total_scored_window: number;
  latency_ms: {
    p50: number;
    p95: number;
    p99: number;
    max: number;
  };
  within_sla_target: boolean;
  tenant_tier_breakdown: Record<string, number>;
  tenant_verdict_breakdown: Record<string, number>;
  recent_events: TelemetryEventRow[];
  dependencies: {
    redis_reachable: boolean;
    bloom_available: boolean;
    kafka_ready: boolean;
    kafka_queued: number;
    kafka_delivered: number;
    kafka_dlq: number;
  };
  principal: {
    tenant_id: string;
    tenant_slug: string;
    role: string;
  };
}

export interface TenantPolicyEntry {
  field: string;
  action: "ALLOW" | "BLOCK";
}

export interface TenantPolicyListResponse {
  tenant_id: string;
  tenant_slug: string;
  entries: TenantPolicyEntry[];
}
