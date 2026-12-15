package com.guardurl.controlplane.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.logging.JsonRedactor;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

/**
 * Records verified analyst ground-truth feedback labels into PostgreSQL {@code feedback_labels}
 * under tenant RLS and emits {@code FeedbackLabelsEvent} messages to Kafka {@code feedback.labels}
 * (with automatic {@code feedback.labels.dlq} emission on failure).
 */
@Service
public class FeedbackService {

    private static final Set<String> ALLOWED_LABELS = Set.of("BENIGN", "PHISHING", "MALICIOUS");
    private static final String SCHEMA_VERSION = "1.0.0";

    private final TenantDbExecutor db;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;
    private final AuditLogService auditLogService;
    private final JsonRedactor redactor;
    private final ControlPlaneProperties properties;
    private final LocalWorkspaceStore localStore;

    /**
     * Initializes analyst feedback service without local store fallback.
     *
     * @param db tenant DB executor
     * @param kafkaTemplate Kafka string producer template
     * @param objectMapper Jackson mapper configured with snake_case
     * @param auditLogService audit writer
     * @param redactor structured log sanitizer
     * @param properties control-plane settings
     */
    public FeedbackService(
            TenantDbExecutor db,
            KafkaTemplate<String, String> kafkaTemplate,
            ObjectMapper objectMapper,
            AuditLogService auditLogService,
            JsonRedactor redactor,
            ControlPlaneProperties properties
    ) {
        this(db, kafkaTemplate, objectMapper, auditLogService, redactor, properties, null);
    }

    /**
     * Initializes analyst feedback service with optional local dev fallback.
     *
     * @param db tenant DB executor
     * @param kafkaTemplate Kafka string producer template
     * @param objectMapper Jackson mapper configured with snake_case
     * @param auditLogService audit writer
     * @param redactor structured log sanitizer
     * @param properties control-plane settings
     * @param localStore optional in-memory workspace fallback
     */
    @Autowired
    public FeedbackService(
            TenantDbExecutor db,
            KafkaTemplate<String, String> kafkaTemplate,
            ObjectMapper objectMapper,
            AuditLogService auditLogService,
            JsonRedactor redactor,
            ControlPlaneProperties properties,
            LocalWorkspaceStore localStore
    ) {
        this.db = db;
        this.kafkaTemplate = kafkaTemplate;
        this.objectMapper = objectMapper;
        this.auditLogService = auditLogService;
        this.redactor = redactor;
        this.properties = properties;
        this.localStore = localStore;
    }

    /**
     * Persists a ground-truth label for an existing scan belonging to the authenticated tenant
     * and publishes the canonical contract event to Kafka {@code feedback.labels}.
     *
     * @param principal verified ADMIN or ANALYST principal
     * @param scanId target scan UUID in {@code scan_reports}
     * @param trueLabel label enum (BENIGN, PHISHING, MALICIOUS)
     * @param notes optional analyst notes
     * @param traceId request trace identifier
     * @return stored feedback record and Kafka delivery status
     */
    public FeedbackRecordResponse submitFeedback(
            GuardUrlPrincipal principal,
            UUID scanId,
            String trueLabel,
            String notes,
            String traceId
    ) {
        if (!RolePolicy.ROLE_ADMIN.equals(principal.role())
                && !RolePolicy.ROLE_ANALYST.equals(principal.role())
                && !principal.hasScope("feedback:write")) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Only ADMIN or ANALYST roles may submit feedback labels");
        }
        String normalizedLabel = trueLabel == null ? "" : trueLabel.trim().toUpperCase(Locale.ROOT);
        if (!ALLOWED_LABELS.contains(normalizedLabel)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "Invalid true_label; allowed values: BENIGN, PHISHING, MALICIOUS"
            );
        }
        String safeNotes = notes != null ? JsonRedactor.redactText(notes.trim()) : null;
        if (safeNotes != null && safeNotes.length() > 4000) {
            safeNotes = safeNotes.substring(0, 4000);
        }

        boolean localFallbackUsed = false;
        ScanTarget target = null;
        try {
            target = resolveTenantScan(principal.tenantId(), scanId);
        } catch (ApiException ex) {
            if (ex.getStatus() == HttpStatus.SERVICE_UNAVAILABLE
                    && localStore != null && localStore.isFallbackPermitted()) {
                localFallbackUsed = true;
            } else {
                throw ex;
            }
        }

        UUID feedbackId = UUID.randomUUID();
        UUID analystId = principal.userId();
        String urlHash;
        String finalNotes = safeNotes;

        if (!localFallbackUsed && target != null) {
            urlHash = target.urlHash();
            try {
                final UUID dbFeedbackId = feedbackId;
                ScanTarget finalTarget = target;
                db.inTenantContext(principal.tenantId(), jdbc -> jdbc.update(
                        "INSERT INTO feedback_labels "
                                + "(id, tenant_id, scan_id, scan_created_at, analyst_id, "
                                + "true_label, notes, exported_for_training) "
                                + "VALUES (?, ?, ?, ?, ?, ?, ?, FALSE)",
                        dbFeedbackId,
                        principal.tenantId(),
                        finalTarget.scanId(),
                        finalTarget.createdAt(),
                        analystId,
                        normalizedLabel,
                        finalNotes
                ));
            } catch (DataAccessException | TransactionException ex) {
                if (localStore != null && localStore.isFallbackPermitted()) {
                    localFallbackUsed = true;
                } else {
                    throw new ApiException(
                            HttpStatus.SERVICE_UNAVAILABLE,
                            "PostgreSQL database unavailable while saving feedback label"
                    );
                }
            }
        } else {
            urlHash = null;
        }

        String occurredAt = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        if (localFallbackUsed) {
            var localSaved = localStore.saveFeedback(
                    principal.tenantId(),
                    scanId,
                    normalizedLabel,
                    safeNotes,
                    "local_session"
            );
            urlHash = localSaved.urlHash();
            feedbackId = UUID.fromString(localSaved.feedbackId());
        }

        Map<String, Object> eventPayload = new LinkedHashMap<>();
        eventPayload.put("schema_version", SCHEMA_VERSION);
        eventPayload.put("event_id", UUID.randomUUID().toString());
        eventPayload.put("tenant_id", principal.tenantId().toString());
        eventPayload.put("url_hash", urlHash);
        eventPayload.put("occurred_at", occurredAt);
        eventPayload.put("trace_id", traceId);
        eventPayload.put("feedback_id", feedbackId.toString());
        eventPayload.put("scan_id", scanId.toString());
        eventPayload.put("analyst_id", analystId.toString());
        eventPayload.put("true_label", normalizedLabel);
        eventPayload.put("notes", safeNotes);
        eventPayload.put("exported_for_training", false);

        String kafkaStatus = publishFeedbackEvent(principal.tenantId(), urlHash, traceId, eventPayload);

        auditLogService.record(
                principal.tenantId(),
                analystId,
                "feedback.recorded",
                "scan:" + scanId,
                Map.of("true_label", normalizedLabel, "kafka_status", kafkaStatus)
        );
        return new FeedbackRecordResponse(
                feedbackId.toString(),
                scanId.toString(),
                normalizedLabel,
                safeNotes,
                kafkaStatus,
                occurredAt
        );
    }

    /**
     * Lists recent analyst feedback labels scoped strictly to the caller's tenant via RLS.
     *
     * @param principal verified principal
     * @param limit max items
     * @return list of feedback labels
     */
    public List<FeedbackRecordResponse> listFeedback(GuardUrlPrincipal principal, int limit) {
        if (!principal.hasScope("scan:read")) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Missing scan:read permission");
        }
        int cappedLimit = Math.max(1, Math.min(100, limit));
        try {
            return db.inTenantContext(principal.tenantId(), jdbc -> jdbc.query(
                    "SELECT id, scan_id, true_label, notes, scan_created_at "
                            + "FROM feedback_labels ORDER BY scan_created_at DESC LIMIT ?",
                    (rs, idx) -> {
                        Timestamp ts = rs.getTimestamp("scan_created_at");
                        return new FeedbackRecordResponse(
                                rs.getString("id"),
                                rs.getString("scan_id"),
                                rs.getString("true_label"),
                                rs.getString("notes"),
                                "persisted",
                                ts != null ? ts.toInstant().toString() : Instant.now().toString()
                        );
                    },
                    cappedLimit
            ));
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                return localStore.listFeedback(principal.tenantId(), cappedLimit).stream()
                        .map(rec -> new FeedbackRecordResponse(
                                rec.feedbackId(),
                                rec.scanId(),
                                rec.trueLabel(),
                                rec.notes(),
                                rec.kafkaStatus(),
                                rec.occurredAt()
                        ))
                        .toList();
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while listing feedback labels"
            );
        }
    }

    private ScanTarget resolveTenantScan(UUID tenantId, UUID scanId) {
        try {
            List<ScanTarget> rows = db.inTenantContext(tenantId, jdbc -> jdbc.query(
                    "SELECT id, created_at, url_hash FROM scan_reports WHERE id = ? LIMIT 1",
                    (rs, idx) -> new ScanTarget(
                            UUID.fromString(rs.getString("id")),
                            rs.getTimestamp("created_at"),
                            rs.getString("url_hash")
                    ),
                    scanId
            ));
            if (rows.isEmpty()) {
                throw new ApiException(
                        HttpStatus.NOT_FOUND,
                        "Scan report not found inside current tenant scope: " + scanId
                );
            }
            return rows.get(0);
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while validating scan ownership"
            );
        }
    }

    private String publishFeedbackEvent(
            UUID tenantId,
            String urlHash,
            String traceId,
            Map<String, Object> payload
    ) {
        if (!properties.isKafkaFeedbackEnabled() || kafkaTemplate == null) {
            return "disabled";
        }
        String key = tenantId + ":" + urlHash;
        try {
            String json = objectMapper.writeValueAsString(payload);
            kafkaTemplate.send(properties.getKafkaFeedbackTopic(), key, json).get(2, TimeUnit.SECONDS);
            return "published";
        } catch (Exception ex) {
            String safeErr = JsonRedactor.redactText(String.valueOf(ex.getMessage()));
            redactor.warn("feedback_kafka_publish_failed", Map.of(
                    "tenant_id", tenantId.toString(),
                    "topic", properties.getKafkaFeedbackTopic(),
                    "error", safeErr
            ));
            sendToDlq(tenantId, urlHash, traceId, payload, safeErr);
            return "dlq_fallback";
        }
    }

    private void sendToDlq(
            UUID tenantId,
            String urlHash,
            String traceId,
            Map<String, Object> originalPayload,
            String errorText
    ) {
        try {
            String nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
            Map<String, Object> dlq = new LinkedHashMap<>();
            dlq.put("schema_version", SCHEMA_VERSION);
            dlq.put("event_id", UUID.randomUUID().toString());
            dlq.put("tenant_id", tenantId.toString());
            dlq.put("url_hash", urlHash);
            dlq.put("occurred_at", nowIso);
            dlq.put("trace_id", traceId);
            dlq.put("source_topic", properties.getKafkaFeedbackTopic());
            dlq.put("original_payload", originalPayload);
            dlq.put("error", errorText.isBlank() ? "Kafka publish failure" : errorText);
            dlq.put("attempt_count", 1);
            dlq.put("failed_at", nowIso);

            String dlqJson = objectMapper.writeValueAsString(dlq);
            kafkaTemplate.send(properties.getKafkaFeedbackDlqTopic(), tenantId + ":" + urlHash, dlqJson)
                    .get(1, TimeUnit.SECONDS);
        } catch (Exception ignore) {
            redactor.warn("feedback_dlq_unavailable", Map.of("tenant_id", tenantId.toString()));
        }
    }

    private record ScanTarget(UUID scanId, Timestamp createdAt, String urlHash) {
    }

    /**
     * Feedback submission confirmation DTO.
     *
     * @param feedbackId created feedback UUID
     * @param scanId linked scan report UUID
     * @param trueLabel analyst label
     * @param notes sanitized notes
     * @param kafkaStatus Kafka delivery outcome
     * @param occurredAt ISO UTC timestamp
     */
    public record FeedbackRecordResponse(
            String feedbackId,
            String scanId,
            String trueLabel,
            String notes,
            String kafkaStatus,
            String occurredAt
    ) {
    }
}
