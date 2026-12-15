package com.guardurl.controlplane;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * End-to-end MockMvc security suite validating zero-trust auth, forged tenant_id rejection,
 * RBAC scope enforcement, sliding-window 429 rate limiting, and downstream inference proxying.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ControlPlaneSecurityWebTest {

    private static HttpServer mockInferenceServer;
    private static final AtomicReference<String> LAST_FORWARDED_AUTH = new AtomicReference<>("");
    private static final AtomicReference<String> LAST_FORWARDED_BODY = new AtomicReference<>("");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private TenantDbExecutor tenantDbExecutor;

    @MockitoBean
    private StringRedisTemplate stringRedisTemplate;

    @MockitoBean
    private KafkaTemplate<String, String> kafkaTemplate;

    @DynamicPropertySource
    static void registerDynamicProps(DynamicPropertyRegistry registry) throws IOException {
        if (mockInferenceServer == null) {
            mockInferenceServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            mockInferenceServer.createContext("/healthz", exchange -> {
                byte[] ok = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, ok.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(ok);
                }
            });
            mockInferenceServer.createContext("/v1/scan", exchange -> {
                LAST_FORWARDED_AUTH.set(exchange.getRequestHeaders().getFirst("Authorization"));
                byte[] reqBytes = exchange.getRequestBody().readAllBytes();
                LAST_FORWARDED_BODY.set(new String(reqBytes, StandardCharsets.UTF_8));
                String response = "{"
                        + "\"scan_id\":\"33333333-3333-4333-8333-333333333333\","
                        + "\"normalized_url\":\"https://login.example.com/auth\","
                        + "\"normalized_host\":\"login.example.com\","
                        + "\"url_hash\":\"" + "a".repeat(64) + "\","
                        + "\"verdict\":\"ALLOW\","
                        + "\"calibrated_prob\":0.04,"
                        + "\"lexical_features\":{\"url_length\":30}"
                        + "}";
                byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
            });
            mockInferenceServer.start();
        }
        registry.add(
                "guardurl.inference-service-url",
                () -> "http://127.0.0.1:" + mockInferenceServer.getAddress().getPort()
        );
    }

    @AfterAll
    static void tearDownServer() {
        if (mockInferenceServer != null) {
            mockInferenceServer.stop(0);
            mockInferenceServer = null;
        }
    }

    @BeforeEach
    void setupMocks() {
        when(tenantDbExecutor.isHealthy()).thenReturn(true);
    }

    @Test
    void rejectsUnauthenticatedRequestsWith401() throws Exception {
        mockMvc.perform(post("/api/v1/scans/check")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").exists());

        mockMvc.perform(get("/api/v1/tenants/me"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/auth/providers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.providers.google").exists());
    }

    @Test
    void rejectsSpoofedTenantIdInRequestBody() throws Exception {
        String analystToken = mintToken("ANALYST", "spoof-prefix", 600);

        mockMvc.perform(post("/api/v1/scans/check")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com\","
                                + "\"tenant_id\":\"22222222-2222-4222-8222-222222222222\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail", containsString("verified authentication credentials")));
    }

    @Test
    void enforcesRbacAcrossViewerAnalystAndAdminRoles() throws Exception {
        String viewerToken = mintToken(RolePolicy.ROLE_VIEWER, "viewer-prefix", 600);
        String analystToken = mintToken(RolePolicy.ROLE_ANALYST, "analyst-prefix", 600);

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("VIEWER"));

        mockMvc.perform(post("/api/v1/scans/check")
                        .header("Authorization", "Bearer " + viewerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://example.com\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/admin/bloom")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://evil.example.com\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/tenants/api-keys")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void enforcesSlidingWindowRateLimitAndReturns429() throws Exception {
        String tightPrefix = "tight-" + UUID.randomUUID();
        String tightToken = mintToken(RolePolicy.ROLE_VIEWER, tightPrefix, 2);

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + tightToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-RateLimit-Remaining", "1"));

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + tightToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-RateLimit-Remaining", "0"));

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + tightToken))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.detail", containsString("rate limit exceeded")));
    }

    @SuppressWarnings("unchecked")
    @Test
    void authenticatesApiKeyAndForwardsVerifiedJwtToInferenceService() throws Exception {
        String rawApiKey = "gurl_live_unit_test_secret_token_999";
        UUID tenantId = UUID.fromString("11111111-1111-4111-8111-111111111111");
        GuardUrlPrincipal expected = new GuardUrlPrincipal(
                tenantId,
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                GuardUrlPrincipal.deterministicActorUuid("apikey:gurl_live_unit"),
                "apikey:gurl_live_unit",
                RolePolicy.ROLE_ADMIN,
                RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN),
                "gurl_live_unit",
                1200,
                "api_key",
                null
        );

        when(tenantDbExecutor.asPlatform(any())).thenAnswer(invocation -> {
            var callback = invocation.getArgument(0, java.util.function.Function.class);
            JdbcTemplate fakeJdbc = org.mockito.Mockito.mock(JdbcTemplate.class);
            when(fakeJdbc.query(any(String.class), any(RowMapper.class), any(Object[].class)))
                    .thenReturn(List.of(expected));
            callback.apply(fakeJdbc);
            return List.of(expected);
        });

        mockMvc.perform(post("/api/v1/scans/check")
                        .header("X-API-Key", rawApiKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://login.example.com/auth\"}"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Control-Plane-Ms"))
                .andExpect(jsonPath("$.verdict").value("ALLOW"))
                .andExpect(jsonPath("$.control_plane_ms").exists());

        String forwardedAuth = LAST_FORWARDED_AUTH.get();
        assertTrue(forwardedAuth.startsWith("Bearer "));
        GuardUrlPrincipal downstreamPrincipal = jwtService.verifyBearerToken(
                forwardedAuth.substring("Bearer ".length())
        );
        assertEquals(tenantId, downstreamPrincipal.tenantId());
        assertFalse(LAST_FORWARDED_BODY.get().contains(ApiKeyAuthService.sha256Hex(rawApiKey)));
        assertFalse(LAST_FORWARDED_BODY.get().contains(":null"));
    }

    private String mintToken(String role, String keyPrefix, int rpm) {
        return jwtService.issueToken(
                UUID.fromString("11111111-1111-4111-8111-111111111111"),
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                "user@demo-soc.guardurl.local",
                role,
                RolePolicy.defaultScopes(role),
                keyPrefix,
                rpm,
                null
        ).accessToken();
    }
}
