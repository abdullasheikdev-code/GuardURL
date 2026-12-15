package com.guardurl.controlplane;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.logging.JsonRedactor;
import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * Verifies Argon2id hashing, SHA-256 API key digests, JWT claims integrity, and secret log redaction.
 */
class CryptographyAndRedactionTest {

    @Test
    void redactsUrlCredentialsTokensAndSecrets() {
        String dirty = "https://alice:topSecret99@phish.test/auth?token=abc123&next=home "
                + "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig key=gurl_live_abcdef123456";
        String cleaned = JsonRedactor.redactText(dirty);

        assertFalse(cleaned.contains("topSecret99"));
        assertFalse(cleaned.contains("alice:"));
        assertFalse(cleaned.contains("abc123"));
        assertFalse(cleaned.contains("eyJhbGciOiJIUzI1NiJ9"));
        assertFalse(cleaned.contains("abcdef123456"));
        assertTrue(cleaned.contains("https://***:***@phish.test/auth"));
        assertTrue(cleaned.contains("Bearer ***"));
        assertTrue(cleaned.contains("gurl_live_***"));
    }

    @Test
    void generatesSha256ApiKeysAndArgon2idHashes() {
        ApiKeyAuthService service = new ApiKeyAuthService(mock(TenantDbExecutor.class));
        ApiKeyAuthService.GeneratedApiKey generated = service.generateApiKey();

        assertTrue(generated.rawKey().startsWith("gurl_live_"));
        assertTrue(generated.keyHash().matches("^[a-f0-9]{64}$"));
        assertEquals(ApiKeyAuthService.sha256Hex(generated.rawKey()), generated.keyHash());

        String hash = service.hashPassword("S3cur3-GuardURL!");
        assertTrue(hash.startsWith("$argon2id$"));
        assertTrue(service.verifyPassword("S3cur3-GuardURL!", hash));
        assertFalse(service.verifyPassword("wrong-password", hash));
        assertNotEquals("S3cur3-GuardURL!", hash);
    }

    @Test
    void issuesAndVerifiesCrossServiceJwtAndRejectsTampering() {
        ControlPlaneProperties props = new ControlPlaneProperties();
        props.setJwtSecret("guardurl-unit-test-hmac-secret-minimum-32-bytes");
        JwtService jwtService = new JwtService(props);

        UUID tenantId = UUID.fromString("11111111-1111-4111-8111-111111111111");
        UUID userId = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        JwtService.IssuedToken token = jwtService.issueToken(
                tenantId,
                "demo-soc",
                "GuardURL Demo SOC",
                "enterprise",
                userId,
                "analyst@demo-soc.guardurl.local",
                RolePolicy.ROLE_ANALYST,
                RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST),
                "gurl_live_abc",
                450,
                null
        );

        GuardUrlPrincipal principal = jwtService.verifyBearerToken(token.accessToken());
        assertEquals(tenantId, principal.tenantId());
        assertEquals("demo-soc", principal.tenantSlug());
        assertEquals(RolePolicy.ROLE_ANALYST, principal.role());
        assertEquals(450, principal.rateLimitRpm());
        assertTrue(principal.hasScope("scan:write"));

        String tampered = token.accessToken() + "tamper";
        assertThrows(ApiException.class, () -> jwtService.verifyBearerToken(tampered));
    }
}
