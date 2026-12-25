package com.guardurl.controlplane.config;

import com.guardurl.controlplane.logging.JsonRedactor;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Idempotently provisions core GuardURL PostgreSQL tables, RLS policies, and the default workspace
 * row at startup and on demand so fresh managed Postgres instances (e.g., Render PostgreSQL) work
 * reliably even after cold-start sleep without requiring manual {@code init-db.sql} execution.
 */
@Component
public class SchemaBootstrapService implements ApplicationRunner {

    private static final String DEFAULT_TENANT_ID = "11111111-1111-4111-8111-111111111111";

    private final ObjectProvider<JdbcTemplate> jdbcProvider;
    private final ControlPlaneProperties properties;
    private final JsonRedactor redactor;
    private final AtomicBoolean initialized = new AtomicBoolean(false);
    private final AtomicReference<String> lastError = new AtomicReference<>(null);

    public SchemaBootstrapService(
            ObjectProvider<JdbcTemplate> jdbcProvider,
            ControlPlaneProperties properties,
            JsonRedactor redactor
    ) {
        this.jdbcProvider = jdbcProvider;
        this.properties = properties;
        this.redactor = redactor;
    }

    @Override
    public void run(ApplicationArguments args) {
        ensureInitialized();
    }

    /**
     * Returns whether PostgreSQL core auth/tenant tables and RLS policies have been verified ready.
     */
    public boolean isSchemaReady() {
        return initialized.get();
    }

    /**
     * Returns the latest non-secret schema initialization diagnostic if bootstrap has not succeeded yet.
     */
    public String getLastError() {
        return lastError.get();
    }

    /**
     * Ensures core control-plane tables and RLS policies exist in PostgreSQL. Safe and retryable.
     */
    public synchronized void ensureInitialized() {
        if (initialized.get() || "test".equalsIgnoreCase(properties.getEnvironment())) {
            return;
        }
        JdbcTemplate jdbc = jdbcProvider.getIfAvailable();
        if (jdbc == null) {
            lastError.set("JdbcTemplate unavailable");
            return;
        }
        try {
            jdbc.queryForObject("SELECT 1", Integer.class);
            executeCoreAuthDdl(jdbc);
            executeTelemetryPartitionDdl(jdbc);
            initialized.set(true);
            lastError.set(null);
            redactor.info("postgres_schema_ready", Map.of("environment", properties.getEnvironment()));
        } catch (Exception ex) {
            String summary = ex.getClass().getSimpleName() + ": "
                    + JsonRedactor.redactText(ex.getMessage() == null ? "unavailable" : ex.getMessage());
            lastError.set(summary);
            redactor.warn("postgres_schema_bootstrap_deferred", Map.of(
                    "exception_type", ex.getClass().getSimpleName(),
                    "detail", summary
            ));
        }
    }

    private void executeCoreAuthDdl(JdbcTemplate jdbc) {
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                  name TEXT NOT NULL,
                  slug TEXT NOT NULL UNIQUE,
                  plan_tier TEXT NOT NULL DEFAULT 'free'
                    CONSTRAINT chk_tenants_plan_tier CHECK (plan_tier IN ('free', 'pro', 'enterprise')),
                  is_active BOOLEAN NOT NULL DEFAULT true,
                  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """);

        jdbc.execute("""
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
                )
                """);

        jdbc.execute("""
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
                )
                """);

        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
                  action TEXT NOT NULL,
                  target_resource TEXT NOT NULL,
                  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """);

        jdbc.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_created_at ON audit_logs (tenant_id, created_at DESC)");

        applyTenantIsolationRls(jdbc, new String[]{"users", "api_keys", "audit_logs"});

        jdbc.update(
                "INSERT INTO tenants (id, name, slug, plan_tier, is_active) VALUES (?::uuid, ?, ?, ?, TRUE) "
                        + "ON CONFLICT (slug) DO NOTHING",
                DEFAULT_TENANT_ID,
                "GuardURL Enterprise SOC",
                "demo-soc",
                "enterprise"
        );
    }

    private void executeTelemetryPartitionDdl(JdbcTemplate jdbc) {
        jdbc.execute("""
                CREATE OR REPLACE FUNCTION set_updated_at()
                RETURNS TRIGGER
                LANGUAGE plpgsql
                AS $$
                BEGIN
                  NEW.updated_at = now();
                  RETURN NEW;
                END;
                $$
                """);

        jdbc.execute("""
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
                ) PARTITION BY RANGE (created_at)
                """);

        jdbc.execute("""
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
                $$
                """);

        jdbc.queryForObject("SELECT ensure_scan_reports_partitions(3)", String.class);
        jdbc.execute("CREATE TABLE IF NOT EXISTS scan_reports_default PARTITION OF scan_reports DEFAULT");

        jdbc.execute("""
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
                )
                """);

        jdbc.execute("CREATE INDEX IF NOT EXISTS idx_scan_reports_tenant_created_at ON scan_reports (tenant_id, created_at DESC)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS idx_scan_reports_tenant_url_hash ON scan_reports (tenant_id, url_hash)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS idx_feedback_labels_scan_id ON feedback_labels (scan_id)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS idx_feedback_labels_tenant_id ON feedback_labels (tenant_id)");

        applyTenantIsolationRls(jdbc, new String[]{"scan_reports", "feedback_labels"});
    }

    private void applyTenantIsolationRls(JdbcTemplate jdbc, String[] tables) {
        for (String table : tables) {
            jdbc.execute("ALTER TABLE " + table + " ENABLE ROW LEVEL SECURITY");
            jdbc.execute("ALTER TABLE " + table + " FORCE ROW LEVEL SECURITY");
            jdbc.execute("DROP POLICY IF EXISTS tenant_isolation_policy ON " + table);
            jdbc.execute("CREATE POLICY tenant_isolation_policy ON " + table
                    + " USING (current_setting('app.platform_scope', true) = 'true'"
                    + " OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
                    + " WITH CHECK (current_setting('app.platform_scope', true) = 'true'"
                    + " OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)");
        }
    }
}
