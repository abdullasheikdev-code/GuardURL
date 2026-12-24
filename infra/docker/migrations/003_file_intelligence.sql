-- Migration 003: File & Attachment Intelligence Reports (PostgreSQL 17 + RLS)

CREATE TABLE IF NOT EXISTS file_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL
    CONSTRAINT chk_file_reports_sha256 CHECK (sha256 ~ '^[a-f0-9]{64}$'),
  filename TEXT NOT NULL,
  detected_mime TEXT NOT NULL,
  size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
  file_category TEXT NOT NULL
    CONSTRAINT chk_file_reports_category CHECK (
      file_category IN ('PDF', 'OFFICE', 'PE_EXECUTABLE', 'SCRIPT', 'ARCHIVE', 'OTHER')
    ),
  verdict TEXT NOT NULL
    CONSTRAINT chk_file_reports_verdict CHECK (
      verdict IN ('BENIGN', 'SUSPICIOUS', 'MALICIOUS', 'UNKNOWN')
    ),
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  findings JSONB NOT NULL DEFAULT '[]'::jsonb,
  extracted_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_file_reports_tenant_created
  ON file_reports (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_file_reports_tenant_sha256
  ON file_reports (tenant_id, sha256);

ALTER TABLE file_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_reports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON file_reports;
CREATE POLICY tenant_isolation_policy ON file_reports
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON file_reports TO guardurl_app;
