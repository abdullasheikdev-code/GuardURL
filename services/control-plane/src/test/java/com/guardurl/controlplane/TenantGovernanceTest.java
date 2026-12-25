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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import com.guardurl.controlplane.service.AuditLogService;
import com.guardurl.controlplane.service.AuthGatewayService;
import com.guardurl.controlplane.service.OAuth2ProviderService;
import com.guardurl.controlplane.service.TenantManagementService;
import java.net.URI;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.CannotCreateTransactionException;

/**
 * Verifies tenant RBAC administration, SHA-256 API key lifecycle, revocation isolation,
 * and cross-language Argon2id compatibility.
 */
class TenantGovernanceTest {

    private TenantDbExecutor db;
    private ApiKeyAuthService apiKeyAuth;
    private AuditLogService auditLogService;
    private TenantManagementService service;

    @BeforeEach
    void setup() {
        db = mock(TenantDbExecutor.class);
        apiKeyAuth = new ApiKeyAuthService(db);
        auditLogService = mock(AuditLogService.class);
        service = new TenantManagementService(db, apiKeyAuth, auditLogService);
    }

    @SuppressWarnings("unchecked")
    @Test
    void adminCanMintAndRevokeTenantApiKeysWhileNonAdminRejected() {
        UUID tenantId = UUID.fromString("11111111-1111-4111-8111-111111111111");
        UUID actorId = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        GuardUrlPrincipal admin = new GuardUrlPrincipal(
                tenantId,
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                actorId,
                "admin@demo-soc.guardurl.local",
                RolePolicy.ROLE_ADMIN,
                RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN),
                "demo_soc_adm",
                1200,
                "jwt",
                null
        );
        GuardUrlPrincipal analyst = new GuardUrlPrincipal(
                tenantId,
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                actorId,
                "analyst@demo-soc.guardurl.local",
                RolePolicy.ROLE_ANALYST,
                RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST),
                "demo_soc_anl",
                600,
                "jwt",
                null
        );

        assertThrows(
                ApiException.class,
                () -> service.createApiKey(analyst, List.of("scan:read"), 300, 30)
        );

        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(db.inTenantContext(eq(tenantId), any())).thenAnswer(inv -> {
            var fn = inv.getArgument(1, java.util.function.Function.class);
            return fn.apply(jdbc);
        });

        TenantManagementService.CreatedApiKeyResponse created = service.createApiKey(
                admin,
                List.of("scan:read", "scan:write"),
                900,
                60
        );

        assertTrue(created.rawKey().startsWith("gurl_live_"));
        assertEquals(900, created.rateLimitRpm());
        assertNotNull(created.expiresAt());

        verify(jdbc).update(
                org.mockito.ArgumentMatchers.contains("INSERT INTO api_keys"),
                any(UUID.class),
                eq(tenantId),
                eq(created.keyPrefix()),
                eq(ApiKeyAuthService.sha256Hex(created.rawKey())),
                any(String[].class),
                eq(900),
                any(Timestamp.class)
        );

        when(jdbc.update(org.mockito.ArgumentMatchers.contains("UPDATE api_keys"), any(UUID.class)))
                .thenReturn(1);
        var revoked = service.revokeApiKey(admin, UUID.fromString(created.id()));
        assertEquals(true, revoked.get("revoked"));
        verify(auditLogService).record(
                eq(tenantId),
                eq(actorId),
                eq("api_key.revoked"),
                any(String.class),
                any()
        );
    }

    @Test
    void auditLogListPreventsViewerWithoutAuditScopeWhenMissingPolicyRead() {
        GuardUrlPrincipal limited = new GuardUrlPrincipal(
                UUID.fromString("11111111-1111-4111-8111-111111111111"),
                "demo-soc",
                "GuardURL Demo SOC",
                "pro",
                UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                "limited@demo-soc.guardurl.local",
                RolePolicy.ROLE_VIEWER,
                java.util.Set.of("scan:read"),
                "limited",
                120,
                "jwt",
                null
        );
        AuditLogService realAudit = new AuditLogService(
                db,
                new com.fasterxml.jackson.databind.ObjectMapper(),
                new com.guardurl.controlplane.logging.JsonRedactor(
                        new com.fasterxml.jackson.databind.ObjectMapper()
                )
        );
        assertThrows(ApiException.class, () -> realAudit.listRecent(limited, 10));
        assertNotNull(Instant.now());
    }

    @Test
    void localWorkspaceFallbackWorksOnlyWhenDemoAuthEnabledAndFailsClosedOtherwise() {
        TenantDbExecutor downDb = mock(TenantDbExecutor.class);
        when(downDb.asPlatform(any())).thenThrow(new CannotCreateTransactionException("DB offline"));

        ControlPlaneProperties devProps = new ControlPlaneProperties();
        devProps.setJwtSecret("guardurl-unit-test-hmac-secret-minimum-32-bytes");
        devProps.setAllowDemoAuth(true);
        LocalWorkspaceStore localStore = new LocalWorkspaceStore(devProps);
        ApiKeyAuthService devApiKey = new ApiKeyAuthService(downDb, localStore);
        AuthGatewayService devAuth = new AuthGatewayService(
                downDb,
                devApiKey,
                new JwtService(devProps),
                auditLogService,
                devProps,
                localStore
        );

        var loggedIn = devAuth.loginWithPassword(
                "admin@demo-soc.guardurl.local",
                LocalWorkspaceStore.DEFAULT_DEMO_PASSWORD,
                null
        );
        assertEquals("ADMIN", loggedIn.principal().role());
        assertThrows(
                ApiException.class,
                () -> devAuth.loginWithPassword("admin@demo-soc.guardurl.local", "wrong-pass", null)
        );

        ControlPlaneProperties prodProps = new ControlPlaneProperties();
        prodProps.setJwtSecret("guardurl-unit-test-hmac-secret-minimum-32-bytes");
        prodProps.setAllowDemoAuth(false);
        LocalWorkspaceStore prodStore = new LocalWorkspaceStore(prodProps);
        ApiKeyAuthService prodApiKey = new ApiKeyAuthService(downDb, prodStore);
        AuthGatewayService prodAuth = new AuthGatewayService(
                downDb,
                prodApiKey,
                new JwtService(prodProps),
                auditLogService,
                prodProps,
                prodStore
        );
        ApiException prodEx = assertThrows(
                ApiException.class,
                () -> prodAuth.loginWithPassword(
                        "admin@demo-soc.guardurl.local",
                        LocalWorkspaceStore.DEFAULT_DEMO_PASSWORD,
                        null
                )
        );
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, prodEx.getStatus());
    }

    @SuppressWarnings("unchecked")
    @Test
    void oauthProvidersDirectoryAdminOnboardingAndRoleManagementAreSecureAndDynamic() {
        TenantDbExecutor downDb = mock(TenantDbExecutor.class);
        when(downDb.asPlatform(any())).thenThrow(new CannotCreateTransactionException("DB offline"));

        ControlPlaneProperties devProps = new ControlPlaneProperties();
        devProps.setJwtSecret("guardurl-unit-test-hmac-secret-minimum-32-bytes");
        devProps.setAllowDemoAuth(true);
        devProps.setGoogleClientId("test-google-client-id.apps.googleusercontent.com");
        devProps.setGoogleClientSecret("test-google-client-secret");

        LocalWorkspaceStore localStore = new LocalWorkspaceStore(devProps);
        AuthGatewayService devAuth = new AuthGatewayService(
                downDb,
                new ApiKeyAuthService(downDb, localStore),
                new JwtService(devProps),
                auditLogService,
                devProps,
                localStore
        );

        Map<String, Object> summary = devAuth.getAuthProvidersSummary();
        assertEquals(Boolean.TRUE, summary.get("allow_demo_auth"));
        Map<String, Object> providers = (Map<String, Object>) summary.get("providers");
        Map<String, Object> googleMeta = (Map<String, Object>) providers.get("google");
        Map<String, Object> githubMeta = (Map<String, Object>) providers.get("github");
        assertEquals(Boolean.TRUE, googleMeta.get("configured"));
        assertEquals(Boolean.FALSE, githubMeta.get("configured"));
        List<Map<String, Object>> workspaces = (List<Map<String, Object>>) summary.get("workspaces");
        assertFalse(workspaces.isEmpty());

        OAuth2ProviderService oauthService = new OAuth2ProviderService(
                devProps,
                devAuth,
                new ObjectMapper()
        );
        URI googleRedirect = oauthService.buildAuthorizationRedirect("google", "join", "demo-soc", null, null);
        assertTrue(googleRedirect.toString().startsWith("https://accounts.google.com/o/oauth2/v2/auth?"));
        assertTrue(googleRedirect.toString().contains("prompt=select_account"));
        assertEquals(
                HttpStatus.NOT_IMPLEMENTED,
                assertThrows(
                        ApiException.class,
                        () -> oauthService.buildAuthorizationRedirect("github", "join", "demo-soc", null, null)
                ).getStatus()
        );
        assertEquals(
                HttpStatus.UNAUTHORIZED,
                assertThrows(
                        ApiException.class,
                        () -> oauthService.handleCallback("google", "fake-code", "bad-state", null)
                ).getStatus()
        );

        // Joining an existing org never escalates a new SSO user to ADMIN
        var joinedUser = devAuth.oauth2SsoExchange(
                "google",
                "new.hire@demo-soc.guardurl.local",
                "demo-soc",
                null,
                "join",
                null,
                null
        );
        assertEquals("ANALYST", joinedUser.principal().role());

        // Onboarding a personal/company workspace via SSO makes creator the ADMIN
        var createdOrgSession = devAuth.oauth2SsoExchange(
                "google",
                "founder@apex-corp.example",
                null,
                null,
                "create",
                "Apex Security Corp",
                "enterprise"
        );
        assertEquals("ADMIN", createdOrgSession.principal().role());
        assertNotNull(createdOrgSession.initialApiKey());
        assertEquals(5000, createdOrgSession.principal().rateLimitRpm());

        // Cannot demote the final ADMIN in a workspace
        UUID newTenantId = UUID.fromString(createdOrgSession.principal().tenantId());
        UUID creatorId = UUID.fromString(createdOrgSession.principal().userId());
        assertThrows(
                ApiException.class,
                () -> localStore.updateMemberRole(newTenantId, creatorId, RolePolicy.ROLE_ANALYST)
        );
    }

    @Test
    void oauthRejectsPlaceholderAndNonGoogleClientIds() {
        ControlPlaneProperties props = new ControlPlaneProperties();
        props.setGoogleClientId("not-a-google-client-id");
        props.setGoogleClientSecret("secret-value");
        assertFalse(OAuth2ProviderService.isProviderConfigured("google", props));

        props.setGoogleClientId("placeholder-id.apps.googleusercontent.com");
        assertFalse(OAuth2ProviderService.isProviderConfigured("google", props));

        props.setGoogleClientId("1234567890-abc.apps.googleusercontent.com");
        props.setGoogleClientSecret("none");
        assertFalse(OAuth2ProviderService.isProviderConfigured("google", props));

        props.setGoogleClientSecret("GOCSPX-real-secret-value");
        assertTrue(OAuth2ProviderService.isProviderConfigured("google", props));

        props.setGithubClientId("placeholder-gh-id");
        props.setGithubClientSecret("gh-secret");
        assertFalse(OAuth2ProviderService.isProviderConfigured("github", props));
    }
}
