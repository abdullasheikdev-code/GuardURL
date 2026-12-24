-- Migration 002: Global Threat Intelligence Graph (PostgreSQL 17 + RLS)
-- Stores normalized indicator nodes and explainable infrastructure relationships without adding
-- a separate graph database service (ADR 001 lean data layer).

CREATE TABLE IF NOT EXISTS intel_nodes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  node_type TEXT NOT NULL
    CONSTRAINT chk_intel_nodes_type CHECK (
      node_type IN (
        'DOMAIN',
        'IP',
        'ASN',
        'TLS_CERT',
        'NAMESERVER',
        'REDIRECT_TARGET',
        'BRAND',
        'VISUAL_DHASH',
        'URL'
      )
    ),
  node_value TEXT NOT NULL,
  is_shared_cdn BOOLEAN NOT NULL DEFAULT false,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_intel_nodes_scope_type_value
  ON intel_nodes (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), node_type, node_value);

CREATE INDEX IF NOT EXISTS idx_intel_nodes_type_value
  ON intel_nodes (node_type, node_value);

CREATE TABLE IF NOT EXISTS intel_edges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  src_node_id UUID NOT NULL REFERENCES intel_nodes(id) ON DELETE CASCADE,
  dst_node_id UUID NOT NULL REFERENCES intel_nodes(id) ON DELETE CASCADE,
  edge_type TEXT NOT NULL
    CONSTRAINT chk_intel_edges_type CHECK (
      edge_type IN (
        'RESOLVES_TO_IP',
        'ANNOUNCED_BY_ASN',
        'USES_TLS_CERT',
        'USES_NAMESERVER',
        'REDIRECTS_TO',
        'TARGETS_BRAND',
        'SHARES_VISUAL_TEMPLATE',
        'OBSERVED_URL'
      )
    ),
  weight NUMERIC(4, 3) NOT NULL DEFAULT 0.500
    CONSTRAINT chk_intel_edges_weight CHECK (weight >= 0.0 AND weight <= 1.0),
  shared_cdn_suppressed BOOLEAN NOT NULL DEFAULT false,
  confidence INTEGER NOT NULL DEFAULT 50
    CONSTRAINT chk_intel_edges_conf CHECK (confidence >= 0 AND confidence <= 100),
  evidence TEXT NOT NULL,
  source TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_intel_edges_src ON intel_edges (src_node_id);
CREATE INDEX IF NOT EXISTS idx_intel_edges_dst ON intel_edges (dst_node_id);
CREATE INDEX IF NOT EXISTS idx_intel_edges_tenant_obs ON intel_edges (tenant_id, observed_at DESC);

-- RLS: Global public-feed nodes/edges (tenant_id IS NULL) are readable by all authenticated
-- tenants; tenant-private scan observations are strictly isolated per tenant_id.
ALTER TABLE intel_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel_nodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON intel_nodes;
CREATE POLICY tenant_isolation_policy ON intel_nodes
  FOR SELECT
  USING (
    tenant_id IS NULL
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );
DROP POLICY IF EXISTS tenant_write_policy ON intel_nodes;
CREATE POLICY tenant_write_policy ON intel_nodes
  FOR INSERT
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE intel_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE intel_edges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON intel_edges;
CREATE POLICY tenant_isolation_policy ON intel_edges
  FOR SELECT
  USING (
    tenant_id IS NULL
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  );
DROP POLICY IF EXISTS tenant_write_policy ON intel_edges;
CREATE POLICY tenant_write_policy ON intel_edges
  FOR INSERT
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON intel_nodes, intel_edges TO guardurl_app;
