-- Migration 004: Enterprise SOC Case Management & Threat Hunting (PostgreSQL 17 + RLS)

CREATE TABLE IF NOT EXISTS soc_cases (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN'
    CONSTRAINT chk_soc_cases_status CHECK (status IN ('OPEN', 'TRIAGING', 'CONTAINED', 'CLOSED')),
  severity TEXT NOT NULL DEFAULT 'MEDIUM'
    CONSTRAINT chk_soc_cases_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  target_indicator TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  assigned_to UUID REFERENCES users(id) ON DELETE SET NULL,
  sla_due_at TIMESTAMPTZ NOT NULL,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soc_case_notes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  case_id UUID NOT NULL REFERENCES soc_cases(id) ON DELETE CASCADE,
  author_id UUID REFERENCES users(id) ON DELETE SET NULL,
  note TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS saved_hunts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  filter_spec JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  last_run_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_soc_cases_tenant_status ON soc_cases (tenant_id, status, sla_due_at);
CREATE INDEX IF NOT EXISTS idx_soc_case_notes_case ON soc_case_notes (case_id, created_at);
CREATE INDEX IF NOT EXISTS idx_saved_hunts_tenant ON saved_hunts (tenant_id, created_at DESC);

DROP TRIGGER IF EXISTS trg_soc_cases_updated_at ON soc_cases;
CREATE TRIGGER trg_soc_cases_updated_at
  BEFORE UPDATE ON soc_cases
  FOR EACH ROW
  EXECUTE FUNCTION set_updated_at();

ALTER TABLE soc_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON soc_cases;
CREATE POLICY tenant_isolation_policy ON soc_cases
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE soc_case_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_case_notes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON soc_case_notes;
CREATE POLICY tenant_isolation_policy ON soc_case_notes
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE saved_hunts ENABLE ROW LEVEL SECURITY;
ALTER TABLE saved_hunts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON saved_hunts;
CREATE POLICY tenant_isolation_policy ON saved_hunts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON soc_cases, soc_case_notes, saved_hunts TO guardurl_app;
