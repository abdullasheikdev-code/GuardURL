package com.guardurl.controlplane.security;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Executes PostgreSQL queries either in pre-authentication platform scope or inside an
 * explicit RLS-enforced transaction pinned to the verified tenant UUID, with a short-lived
 * outage circuit breaker to avoid repeated TCP connection stalls when DB is stopped.
 */
@Component
public class TenantDbExecutor {

    private static final long CIRCUIT_OPEN_MS = 5_000L;

    private final JdbcTemplate jdbcTemplate;
    private final TransactionTemplate transactionTemplate;
    private final AtomicLong circuitOpenUntilMs = new AtomicLong(0L);

    /**
     * Creates a tenant-aware DB execution wrapper.
     *
     * @param jdbcTemplate Spring JDBC template
     * @param transactionManager Spring transaction manager
     */
    public TenantDbExecutor(JdbcTemplate jdbcTemplate, PlatformTransactionManager transactionManager) {
        this.jdbcTemplate = jdbcTemplate;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    /**
     * Runs a database callback under PostgreSQL Row-Level Security using the non-superuser
     * {@code guardurl_app} role and session variable {@code app.tenant_id}.
     *
     * @param tenantId verified tenant UUID from token or API key
     * @param callback transactional JDBC work
     * @param <T> return value type
     * @return callback result
     */
    public <T> T inTenantContext(UUID tenantId, Function<JdbcTemplate, T> callback) {
        ensureCircuitClosed();
        try {
            return transactionTemplate.execute(status -> {
                jdbcTemplate.execute("SET LOCAL ROLE guardurl_app");
                jdbcTemplate.queryForObject(
                        "SELECT set_config('app.tenant_id', ?, true)",
                        String.class,
                        tenantId.toString()
                );
                return callback.apply(jdbcTemplate);
            });
        } catch (CannotCreateTransactionException | DataAccessResourceFailureException ex) {
            tripCircuit();
            throw ex;
        }
    }

    /**
     * Runs a database callback in transaction with platform credentials for pre-authentication
     * lookups (login, SHA-256 API key resolution, or atomic organization onboarding).
     *
     * @param callback transactional JDBC work
     * @param <T> return value type
     * @return callback result
     */
    public <T> T asPlatform(Function<JdbcTemplate, T> callback) {
        ensureCircuitClosed();
        try {
            return transactionTemplate.execute(status -> {
                jdbcTemplate.queryForObject(
                        "SELECT set_config('app.platform_scope', 'true', true)",
                        String.class
                );
                return callback.apply(jdbcTemplate);
            });
        } catch (CannotCreateTransactionException | DataAccessResourceFailureException ex) {
            tripCircuit();
            throw ex;
        }
    }

    /**
     * Executes a lightweight DB probe without opening an RLS context.
     *
     * @return true when PostgreSQL responds cleanly
     */
    public boolean isHealthy() {
        if (System.currentTimeMillis() < circuitOpenUntilMs.get()) {
            return false;
        }
        try {
            Integer ok = jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            if (ok != null && ok == 1) {
                circuitOpenUntilMs.set(0L);
                return true;
            }
            return false;
        } catch (Exception ignore) {
            tripCircuit();
            return false;
        }
    }

    private void ensureCircuitClosed() {
        if (System.currentTimeMillis() < circuitOpenUntilMs.get()) {
            throw new CannotCreateTransactionException("PostgreSQL circuit breaker open");
        }
    }

    private void tripCircuit() {
        circuitOpenUntilMs.set(System.currentTimeMillis() + CIRCUIT_OPEN_MS);
    }
}
