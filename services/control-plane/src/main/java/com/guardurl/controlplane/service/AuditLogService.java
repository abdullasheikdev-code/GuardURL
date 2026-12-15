package com.guardurl.controlplane.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.logging.JsonRedactor;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.TenantDbExecutor;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

/**
 * Records and queries immutable tenant-scoped security audit events in {@code audit_logs}
 * under PostgreSQL Row-Level Security while stripping URL credentials and secrets.
 */
@Service
public class AuditLogService {

    private final TenantDbExecutor db;
    private final ObjectMapper objectMapper;
    private final JsonRedactor redactor;
    private final LocalWorkspaceStore localStore;

    /**
     * Constructs audit log service without local store fallback.
     *
     * @param db tenant-scoped DB executor
     * @param objectMapper Jackson mapper for JSONB serialization
     * @param redactor structured log sanitizer
     */
    public AuditLogService(TenantDbExecutor db, ObjectMapper objectMapper, JsonRedactor redactor) {
        this(db, objectMapper, redactor, null);
    }

    /**
     * Constructs audit log service with optional local store fallback when DB is unreachable.
     *
     * @param db tenant-scoped DB executor
     * @param objectMapper Jackson mapper for JSONB serialization
     * @param redactor structured log sanitizer
     * @param localStore optional in-memory workspace fallback
     */
    @Autowired
    public AuditLogService(
            TenantDbExecutor db,
            ObjectMapper objectMapper,
            JsonRedactor redactor,
            LocalWorkspaceStore localStore
    ) {
        this.db = db;
        this.objectMapper = objectMapper;
        this.redactor = redactor;
        this.localStore = localStore;
    }

    /**
     * Persists a sanitized audit record for the active tenant and logs structured JSON.
     *
     * @param tenantId verified tenant UUID
     * @param actorId verified actor UUID
     * @param action canonical action identifier (e.g. auth.login, api_key.created)
     * @param targetResource sanitized target resource string
     * @param metadata arbitrary event details (automatically redacted)
     */
    public void record(
            UUID tenantId,
            UUID actorId,
            String action,
            String targetResource,
            Map<String, Object> metadata
    ) {
        String safeTarget = JsonRedactor.redactText(targetResource);
        Map<String, Object> cleanMetadata = JsonRedactor.sanitizeMap(metadata);
        redactor.info("audit_event", Map.of(
                "tenant_id", tenantId.toString(),
                "actor_id", actorId.toString(),
                "action", action,
                "target_resource", safeTarget
        ));
        try {
            String metadataJson = objectMapper.writeValueAsString(cleanMetadata);
            db.inTenantContext(tenantId, jdbc -> jdbc.update(
                    "INSERT INTO audit_logs (id, tenant_id, actor_id, action, target_resource, metadata) "
                            + "VALUES (?, ?, ?, ?, ?, CAST(? AS jsonb))",
                    UUID.randomUUID(),
                    tenantId,
                    actorId,
                    action,
                    safeTarget,
                    metadataJson
            ));
        } catch (Exception ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.recordAudit(tenantId, actorId, action, safeTarget, cleanMetadata);
            }
            redactor.warn("audit_log_db_write_skipped", Map.of(
                    "tenant_id", tenantId.toString(),
                    "action", action,
                    "reason", JsonRedactor.redactText(String.valueOf(ex.getMessage()))
            ));
        }
    }

    /**
     * Lists recent audit log records strictly isolated to the authenticated principal's tenant.
     *
     * @param principal verified security principal
     * @param limit maximum entries (clamped 1..100)
     * @return recent audit records newest first
     */
    public List<AuditLogItem> listRecent(GuardUrlPrincipal principal, int limit) {
        if (!principal.hasScope("tenant:admin") && !principal.hasScope("policy:read")) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Missing permission to inspect tenant audit logs");
        }
        int cappedLimit = Math.max(1, Math.min(100, limit));
        try {
            return db.inTenantContext(principal.tenantId(), jdbc -> jdbc.query(
                    "SELECT id, tenant_id, actor_id, action, target_resource, metadata::text AS metadata_json, "
                            + "created_at FROM audit_logs "
                            + "ORDER BY created_at DESC LIMIT ?",
                    (rs, rowNum) -> mapRow(rs),
                    cappedLimit
            ));
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                return localStore.listAudits(principal.tenantId(), cappedLimit).stream()
                        .map(rec -> new AuditLogItem(
                                rec.id(),
                                rec.tenantId(),
                                rec.actorId(),
                                rec.action(),
                                rec.targetResource(),
                                rec.metadata(),
                                rec.createdAt()
                        ))
                        .toList();
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Audit database unavailable while reading tenant audit logs"
            );
        }
    }

    private AuditLogItem mapRow(ResultSet rs) throws SQLException {
        String id = rs.getString("id");
        String tenantId = rs.getString("tenant_id");
        String actorId = rs.getString("actor_id");
        String action = rs.getString("action");
        String target = JsonRedactor.redactText(rs.getString("target_resource"));
        String metadataRaw = rs.getString("metadata_json");
        Map<String, Object> metadata = parseJson(metadataRaw);
        Timestamp createdTs = rs.getTimestamp("created_at");
        Instant createdAt = createdTs != null ? createdTs.toInstant() : Instant.now();
        return new AuditLogItem(id, tenantId, actorId, action, target, metadata, createdAt.toString());
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJson(String raw) {
        if (raw == null || raw.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(raw, Map.class);
            return JsonRedactor.sanitizeMap(parsed);
        } catch (Exception ignore) {
            return Map.of();
        }
    }

    /**
     * Immutable audit log DTO returned to authorized SOC dashboard users.
     *
     * @param id audit log UUID
     * @param tenantId verified tenant UUID
     * @param actorId actor UUID
     * @param action action code
     * @param targetResource redacted resource identifier
     * @param metadata redacted JSON metadata map
     * @param createdAt ISO-8601 UTC timestamp
     */
    public record AuditLogItem(
            String id,
            String tenantId,
            String actorId,
            String action,
            String targetResource,
            Map<String, Object> metadata,
            String createdAt
    ) {
    }
}
