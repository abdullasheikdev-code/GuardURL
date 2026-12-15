package com.guardurl.controlplane.security;

import com.guardurl.controlplane.config.ApiException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

/**
 * Validates SHA-256 hashed API keys against PostgreSQL {@code api_keys}, generates new
 * high-entropy {@code gurl_live_*} keys, and handles Argon2id password verification compatible
 * with Python's argon2-cffi library.
 */
@Service
public class ApiKeyAuthService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final HexFormat HEX = HexFormat.of();

    private final TenantDbExecutor db;
    private final LocalWorkspaceStore localStore;
    private final Argon2PasswordEncoder argon2Encoder;

    /**
     * Initializes the API key and Argon2id password service without local fallback.
     *
     * @param db tenant DB executor
     */
    public ApiKeyAuthService(TenantDbExecutor db) {
        this(db, null);
    }

    /**
     * Initializes the API key and Argon2id password service with optional local dev fallback.
     *
     * @param db tenant DB executor
     * @param localStore local workspace fallback when PostgreSQL is offline in dev mode
     */
    @Autowired
    public ApiKeyAuthService(TenantDbExecutor db, LocalWorkspaceStore localStore) {
        this.db = db;
        this.localStore = localStore;
        this.argon2Encoder = new Argon2PasswordEncoder(16, 32, 4, 65536, 3);
    }

    /**
     * Computes lowercase SHA-256 hex digest matching {@code api_keys.key_hash}.
     *
     * @param rawApiKey plaintext API key submitted via header
     * @return 64-char hex digest
     */
    public static String sha256Hex(String rawApiKey) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawApiKey.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    /**
     * Hashes a password with Argon2id for storage in PostgreSQL {@code users.password_hash}.
     *
     * @param rawPassword plaintext password
     * @return encoded Argon2id MCF string
     */
    public String hashPassword(String rawPassword) {
        return argon2Encoder.encode(rawPassword);
    }

    /**
     * Verifies a plaintext password against a stored Argon2id MCF hash.
     *
     * @param rawPassword candidate plaintext password
     * @param encodedHash stored password hash from PostgreSQL
     * @return true when matching
     */
    public boolean verifyPassword(String rawPassword, String encodedHash) {
        if (rawPassword == null || encodedHash == null || encodedHash.isBlank()) {
            return false;
        }
        return argon2Encoder.matches(rawPassword, encodedHash);
    }

    /**
     * Generates a fresh {@code gurl_live_...} API key plus its database storage metadata.
     *
     * @return generated key bundle whose raw secret must be shown once and never stored
     */
    public GeneratedApiKey generateApiKey() {
        byte[] randomBytes = new byte[27];
        SECURE_RANDOM.nextBytes(randomBytes);
        String tokenBody = URL_ENCODER.encodeToString(randomBytes);
        String rawKey = "gurl_live_" + tokenBody;
        String keyPrefix = rawKey.length() >= 16 ? rawKey.substring(0, 16) : rawKey;
        String keyHash = sha256Hex(rawKey);
        return new GeneratedApiKey(rawKey, keyPrefix, keyHash);
    }

    /**
     * Authenticates an API key strictly by SHA-256 lookup against active, non-revoked keys.
     *
     * @param rawKey plaintext API key from {@code X-API-Key} header
     * @return verified principal
     */
    public GuardUrlPrincipal authenticateApiKey(String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Missing API key credential");
        }
        String keyHash = sha256Hex(rawKey.trim());
        try {
            List<GuardUrlPrincipal> matches = db.asPlatform(jdbc -> jdbc.query(
                    "SELECT k.tenant_id, t.slug, t.name, t.plan_tier, t.is_active, "
                            + "k.key_prefix, k.scopes, k.rate_limit_rpm, k.expires_at, k.revoked_at "
                            + "FROM api_keys k "
                            + "JOIN tenants t ON t.id = k.tenant_id "
                            + "WHERE k.key_hash = ? LIMIT 1",
                    (rs, rowNum) -> mapPrincipalRow(rs),
                    keyHash
            ));
            if (matches.isEmpty()) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid API key");
            }
            return matches.get(0);
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                return localStore.authenticateApiKey(rawKey);
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Control-plane identity store unavailable for API key verification"
            );
        }
    }

    private GuardUrlPrincipal mapPrincipalRow(ResultSet rs) throws SQLException {
        boolean tenantActive = rs.getBoolean("is_active");
        Timestamp revokedAt = rs.getTimestamp("revoked_at");
        Timestamp expiresAt = rs.getTimestamp("expires_at");
        if (!tenantActive) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Tenant account is suspended");
        }
        if (revokedAt != null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "API key has been revoked");
        }
        if (expiresAt != null && expiresAt.toInstant().isBefore(Instant.now())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "API key has expired");
        }

        UUID tenantId = UUID.fromString(rs.getString("tenant_id"));
        String tenantSlug = rs.getString("slug");
        String tenantName = rs.getString("name");
        String planTier = rs.getString("plan_tier");
        String keyPrefix = rs.getString("key_prefix");
        int rateLimitRpm = rs.getInt("rate_limit_rpm");
        Set<String> scopes = readScopes(rs.getArray("scopes"));
        String role = deriveRoleFromScopes(scopes);
        String actorId = "apikey:" + keyPrefix;

        return new GuardUrlPrincipal(
                tenantId,
                tenantSlug,
                tenantName,
                planTier,
                GuardUrlPrincipal.deterministicActorUuid(actorId),
                actorId,
                role,
                scopes,
                keyPrefix,
                rateLimitRpm,
                "api_key",
                null
        );
    }

    private Set<String> readScopes(Array sqlArray) throws SQLException {
        if (sqlArray == null) {
            return RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST);
        }
        Object raw = sqlArray.getArray();
        if (raw instanceof String[] strings && strings.length > 0) {
            Set<String> scopes = new LinkedHashSet<>();
            for (String item : strings) {
                if (item != null && !item.isBlank()) {
                    scopes.add(item);
                }
            }
            return Set.copyOf(scopes);
        }
        return RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST);
    }

    private String deriveRoleFromScopes(Set<String> scopes) {
        if (scopes.contains("tenant:admin") || scopes.contains("admin:model") || scopes.contains("admin:bloom")) {
            return RolePolicy.ROLE_ADMIN;
        }
        if (scopes.contains("scan:write")) {
            return RolePolicy.ROLE_ANALYST;
        }
        return RolePolicy.ROLE_VIEWER;
    }

    /**
     * Newly generated API key metadata.
     *
     * @param rawKey plaintext secret to display once and never log
     * @param keyPrefix non-secret identifier prefix
     * @param keyHash SHA-256 hex digest persisted to PostgreSQL
     */
    public record GeneratedApiKey(String rawKey, String keyPrefix, String keyHash) {
    }
}
