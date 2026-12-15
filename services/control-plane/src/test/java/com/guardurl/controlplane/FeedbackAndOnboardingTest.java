package com.guardurl.controlplane;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.logging.JsonRedactor;
import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import com.guardurl.controlplane.service.AuditLogService;
import com.guardurl.controlplane.service.AuthGatewayService;
import com.guardurl.controlplane.service.FeedbackService;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;

/**
 * Verifies atomic tenant signup persistence and Kafka {@code feedback.labels} + DLQ event
 * schema compliance against Draft 2020-12 contracts.
 */
class FeedbackAndOnboardingTest {

    private ObjectMapper mapper;
    private TenantDbExecutor db;
    private AuditLogService auditLogService;
    private ControlPlaneProperties properties;
    private JsonRedactor redactor;

    @BeforeEach
    void init() {
        mapper = new ObjectMapper().setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE);
        db = mock(TenantDbExecutor.class);
        redactor = new JsonRedactor(mapper);
        auditLogService = mock(AuditLogService.class);
        properties = new ControlPlaneProperties();
        properties.setJwtSecret("guardurl-unit-test-hmac-secret-minimum-32-bytes");
        properties.setKafkaFeedbackEnabled(true);
    }

    @SuppressWarnings("unchecked")
    @Test
    void registerOrganizationHashesPasswordAndStoresSha256KeyOnly() {
        ApiKeyAuthService apiKeyAuth = new ApiKeyAuthService(db);
        JwtService jwtService = new JwtService(properties);
        AuthGatewayService authService = new AuthGatewayService(
                db,
                apiKeyAuth,
                jwtService,
                auditLogService,
                properties
        );

        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForObject(any(String.class), eq(Integer.class), any(Object[].class))).thenReturn(0);
        when(db.asPlatform(any())).thenAnswer(inv -> {
            var fn = inv.getArgument(0, java.util.function.Function.class);
            return fn.apply(jdbc);
        });

        AuthGatewayService.AuthSessionResponse res = authService.registerOrganization(
                "Zenith Defense Bank",
                "zenith-bank",
                "enterprise",
                "ciso@zenithbank.example",
                "UltraSecure2026!"
        );

        assertEquals("zenith-bank", res.principal().tenantSlug());
        assertEquals("ADMIN", res.principal().role());
        assertNotNull(res.initialApiKey());
        assertTrue(res.initialApiKey().startsWith("gurl_live_"));
        assertFalse(res.accessToken().isBlank());

        ArgumentCaptor<Object> sqlArgs = ArgumentCaptor.forClass(Object.class);
        verify(jdbc).update(
                org.mockito.ArgumentMatchers.contains("INSERT INTO users"),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture()
        );
        String storedPasswordHash = sqlArgs.getAllValues().get(3).toString();
        assertTrue(storedPasswordHash.startsWith("$argon2id$"));

        verify(jdbc).update(
                org.mockito.ArgumentMatchers.contains("INSERT INTO api_keys"),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture(),
                sqlArgs.capture()
        );
        String storedKeyHash = sqlArgs.getAllValues().get(8).toString();
        assertEquals(ApiKeyAuthService.sha256Hex(res.initialApiKey()), storedKeyHash);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    @Test
    void submitsFeedbackMatchingKafkaSchemaAndFallsBackToDlqOnFailure() throws Exception {
        KafkaTemplate<String, String> kafkaTemplate = mock(KafkaTemplate.class);
        FeedbackService service = new FeedbackService(
                db,
                kafkaTemplate,
                mapper,
                auditLogService,
                redactor,
                properties
        );

        UUID tenantId = UUID.fromString("11111111-1111-4111-8111-111111111111");
        UUID scanId = UUID.fromString("44444444-4444-4444-8444-444444444444");
        UUID analystId = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        GuardUrlPrincipal analyst = new GuardUrlPrincipal(
                tenantId,
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                analystId,
                "analyst@demo-soc.guardurl.local",
                RolePolicy.ROLE_ANALYST,
                RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST),
                "gurl_live_abc",
                600,
                "jwt",
                null
        );

        String urlHash = "b".repeat(64);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(db.inTenantContext(eq(tenantId), any())).thenAnswer(inv -> {
            var fn = inv.getArgument(1, java.util.function.Function.class);
            return fn.apply(jdbc);
        });
        when(jdbc.query(
                org.mockito.ArgumentMatchers.contains("FROM scan_reports"),
                any(RowMapper.class),
                eq(scanId)
        )).thenAnswer(inv -> {
            RowMapper rowMapper = inv.getArgument(1, RowMapper.class);
            var rs = mock(java.sql.ResultSet.class);
            when(rs.getString("id")).thenReturn(scanId.toString());
            when(rs.getTimestamp("created_at")).thenReturn(Timestamp.from(Instant.now()));
            when(rs.getString("url_hash")).thenReturn(urlHash);
            return List.of(rowMapper.mapRow(rs, 0));
        });

        CompletableFuture<SendResult<String, String>> okFuture = CompletableFuture.completedFuture(null);
        when(kafkaTemplate.send(eq("feedback.labels"), any(String.class), any(String.class)))
                .thenReturn(okFuture);

        FeedbackService.FeedbackRecordResponse response = service.submitFeedback(
                analyst,
                scanId,
                "PHISHING",
                "Confirmed credential harvest from https://alice:secret@evil.test/login",
                "tr-unit-01"
        );

        assertEquals("published", response.kafkaStatus());
        assertFalse(response.notes().contains("secret"));

        ArgumentCaptor<String> keyCap = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> payloadCap = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate).send(eq("feedback.labels"), keyCap.capture(), payloadCap.capture());
        assertEquals(tenantId + ":" + urlHash, keyCap.getValue());

        JsonNode event = mapper.readTree(payloadCap.getValue());
        assertEquals("1.0.0", event.get("schema_version").asText());
        assertEquals(tenantId.toString(), event.get("tenant_id").asText());
        assertEquals(scanId.toString(), event.get("scan_id").asText());
        assertEquals(analystId.toString(), event.get("analyst_id").asText());
        assertEquals(urlHash, event.get("url_hash").asText());
        assertEquals("PHISHING", event.get("true_label").asText());
        assertFalse(event.get("exported_for_training").asBoolean());

        assertThrows(ApiException.class, () -> service.submitFeedback(analyst, scanId, "BOGUS", "bad", "tr-02"));

        CompletableFuture<SendResult<String, String>> failedFuture = new CompletableFuture<>();
        failedFuture.completeExceptionally(new RuntimeException("Broker offline"));
        when(kafkaTemplate.send(eq("feedback.labels"), any(String.class), any(String.class)))
                .thenReturn(failedFuture);
        when(kafkaTemplate.send(eq("feedback.labels.dlq"), any(String.class), any(String.class)))
                .thenReturn(okFuture);

        FeedbackService.FeedbackRecordResponse dlqResponse = service.submitFeedback(
                analyst,
                scanId,
                "BENIGN",
                "Verified safe",
                "tr-03"
        );
        assertEquals("dlq_fallback", dlqResponse.kafkaStatus());
        verify(kafkaTemplate).send(eq("feedback.labels.dlq"), eq(tenantId + ":" + urlHash), any(String.class));
    }
}
