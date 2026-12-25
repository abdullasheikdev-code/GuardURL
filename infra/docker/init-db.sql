-- GuardURL PostgreSQL 17 + pgvector schema (idempotent)
-- Source of truth: docs/ARCHITECTURE.md Section 3 + ADR-005 (RLS)

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Non-superuser application role used to enforce Row-Level Security
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardurl_app') THEN
    CREATE ROLE guardurl_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
$$;

-- Shared trigger function for updated_at columns
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- 1. tenants
CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'free'
    CONSTRAINT chk_tenants_plan_tier CHECK (plan_tier IN ('free', 'pro', 'enterprise')),
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. users
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  password_hash TEXT,
  oauth_provider TEXT,
  role TEXT NOT NULL
    CONSTRAINT chk_users_role CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
  CONSTRAINT uq_users_tenant_email UNIQUE (tenant_id, email),
  CONSTRAINT chk_users_auth_method CHECK (password_hash IS NOT NULL OR oauth_provider IS NOT NULL)
);

-- 3. api_keys (SHA-256 hashed keys only; never store raw keys)
CREATE TABLE IF NOT EXISTS api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE
    CONSTRAINT chk_api_keys_sha256 CHECK (key_hash ~ '^[a-f0-9]{64}$'),
  scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  rate_limit_rpm INTEGER NOT NULL DEFAULT 60
    CONSTRAINT chk_api_keys_rpm CHECK (rate_limit_rpm > 0),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ
);

-- 4. scan_reports (monthly range partitioning on created_at)
CREATE TABLE IF NOT EXISTS scan_reports (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  url_hash TEXT NOT NULL
    CONSTRAINT chk_scan_reports_url_hash CHECK (url_hash ~ '^[a-f0-9]{64}$'),
  raw_url TEXT NOT NULL,
  normalized_host TEXT NOT NULL,
  verdict TEXT NOT NULL
    CONSTRAINT chk_scan_reports_verdict CHECK (
      verdict IN ('BENIGN', 'SUSPICIOUS', 'PHISHING', 'MALICIOUS', 'UNKNOWN')
    ),
  risk_score DOUBLE PRECISION NOT NULL
    CONSTRAINT chk_scan_reports_risk_score CHECK (risk_score >= 0.0 AND risk_score <= 1.0),
  scan_stage TEXT NOT NULL
    CONSTRAINT chk_scan_reports_stage CHECK (
      scan_stage IN ('FAST_PATH', 'ENRICHMENT', 'SANDBOX', 'FINAL')
    ),
  lexical_features JSONB NOT NULL DEFAULT '{}'::jsonb,
  enrichment_data JSONB NOT NULL DEFAULT '{}'::jsonb,
  shap_explanation JSONB NOT NULL DEFAULT '{}'::jsonb,
  screenshot_s3_key TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

DROP TRIGGER IF EXISTS trg_scan_reports_updated_at ON scan_reports;
CREATE TRIGGER trg_scan_reports_updated_at
  BEFORE UPDATE ON scan_reports
  FOR EACH ROW
  EXECUTE FUNCTION set_updated_at();

-- Helper function to create monthly scan_reports partitions idempotently
CREATE OR REPLACE FUNCTION ensure_scan_reports_partitions(months_ahead INTEGER DEFAULT 3)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
  base_month DATE := date_trunc('month', now())::date;
  offset_idx INTEGER;
  part_start TIMESTAMPTZ;
  part_end TIMESTAMPTZ;
  part_name TEXT;
BEGIN
  FOR offset_idx IN 0..GREATEST(months_ahead, 0) LOOP
    part_start := ((base_month + (offset_idx || ' months')::interval)::timestamp AT TIME ZONE 'UTC');
    part_end := ((base_month + ((offset_idx + 1) || ' months')::interval)::timestamp AT TIME ZONE 'UTC');
    part_name := format('scan_reports_%s', to_char(part_start AT TIME ZONE 'UTC', 'YYYY_MM'));

    IF to_regclass(format('public.%I', part_name)) IS NULL THEN
      EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF scan_reports FOR VALUES FROM (%L) TO (%L)',
        part_name,
        part_start,
        part_end
      );
    END IF;
  END LOOP;
END;
$$;

-- Create partitions for current month + next 3 months, plus DEFAULT fallback partition
SELECT ensure_scan_reports_partitions(3);
CREATE TABLE IF NOT EXISTS scan_reports_default PARTITION OF scan_reports DEFAULT;

-- 5. feedback_labels (tenant_id & scan_created_at added for RLS + composite FK to partitioned scan_reports)
CREATE TABLE IF NOT EXISTS feedback_labels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL,
  scan_created_at TIMESTAMPTZ NOT NULL,
  analyst_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  true_label TEXT NOT NULL
    CONSTRAINT chk_feedback_labels_true_label CHECK (
      true_label IN ('BENIGN', 'PHISHING', 'MALICIOUS')
    ),
  notes TEXT,
  exported_for_training BOOLEAN NOT NULL DEFAULT false,
  CONSTRAINT fk_feedback_labels_scan
    FOREIGN KEY (scan_id, scan_created_at)
    REFERENCES scan_reports(id, created_at)
    ON DELETE CASCADE
);

-- 6. brand_embeddings (global brand CLIP ViT-B/32 index)
CREATE TABLE IF NOT EXISTS brand_embeddings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  brand_name TEXT NOT NULL,
  official_domain TEXT NOT NULL UNIQUE,
  embedding vector(512) NOT NULL
);

-- 7. audit_logs (created_at included for tenant_id, created_at index)
CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_scan_reports_tenant_created_at
  ON scan_reports (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_scan_reports_tenant_url_hash
  ON scan_reports (tenant_id, url_hash);

CREATE INDEX IF NOT EXISTS idx_scan_reports_enrichment_gin
  ON scan_reports USING GIN (enrichment_data);

CREATE INDEX IF NOT EXISTS idx_brand_embeddings_hnsw_cosine
  ON brand_embeddings USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_feedback_labels_scan_id
  ON feedback_labels (scan_id);

CREATE INDEX IF NOT EXISTS idx_feedback_labels_tenant_id
  ON feedback_labels (tenant_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_created_at
  ON audit_logs (tenant_id, created_at DESC);

-- Row-Level Security (defense-in-depth tenant isolation keyed on app.tenant_id;
-- platform auth/onboarding lookups run transaction-locally with app.platform_scope='true')
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON users;
CREATE POLICY tenant_isolation_policy ON users
  USING (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON api_keys;
CREATE POLICY tenant_isolation_policy ON api_keys
  USING (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );

ALTER TABLE scan_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_reports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON scan_reports;
CREATE POLICY tenant_isolation_policy ON scan_reports
  USING (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );

ALTER TABLE feedback_labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE feedback_labels FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON feedback_labels;
CREATE POLICY tenant_isolation_policy ON feedback_labels
  USING (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON audit_logs;
CREATE POLICY tenant_isolation_policy ON audit_logs
  USING (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_setting('app.platform_scope', true) = 'true'
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );

-- Privileges for non-superuser application role
GRANT USAGE ON SCHEMA public TO guardurl_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO guardurl_app;
GRANT EXECUTE ON FUNCTION ensure_scan_reports_partitions(INTEGER) TO guardurl_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO guardurl_app;
