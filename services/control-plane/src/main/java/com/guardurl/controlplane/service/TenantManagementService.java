package com.guardurl.controlplane.service;

import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import java.sql.Array;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

/**
 * Multi-tenant governance service for managing the authenticated organization, team members,
 * and SHA-256 hashed API keys strictly inside PostgreSQL RLS context.
 */
@Service
public class TenantManagementService {

    private static final Set<String> ALLOWED_PLANS = Set.of("free", "pro", "enterprise");
    private static final Set<String> ALLOWED_SCOPES = Set.of(
            "scan:read",
            "scan:write",
            "policy:read",
            "policy:write",
            "feedback:write",
            "admin:model",
            "admin:bloom",
            "tenant:admin"
    );

    private final TenantDbExecutor db;
    private final ApiKeyAuthService apiKeyAuthService;
    private final AuditLogService auditLogService;
    private final LocalWorkspaceStore localStore;

    /**
     * Initializes tenant management service without local fallback.
     *
     * @param db tenant-aware DB executor
     * @param apiKeyAuthService API key and Argon2id helper
     * @param auditLogService tenant audit log writer
     */
    public TenantManagementService(
            TenantDbExecutor db,
            ApiKeyAuthService apiKeyAuthService,
            AuditLogService auditLogService
    ) {
        this(db, apiKeyAuthService, auditLogService, null);
    }

    /**
     * Initializes tenant management service with optional local dev fallback.
     *
     * @param db tenant-aware DB executor
     * @param apiKeyAuthService API key and Argon2id helper
     * @param auditLogService tenant audit log writer
     * @param localStore local workspace fallback when DB is unavailable in dev mode
     */
    @Autowired
    public TenantManagementService(
            TenantDbExecutor db,
            ApiKeyAuthService apiKeyAuthService,
            AuditLogService auditLogService,
            LocalWorkspaceStore localStore
    ) {
        this.db = db;
        this.apiKeyAuthService = apiKeyAuthService;
        this.auditLogService = auditLogService;
        this.localStore = localStore;
    }

    /**
     * Retrieves workspace profile, users, and non-secret API key metadata for the caller's tenant.
     *
     * @param principal verified caller principal
     * @return tenant workspace snapshot
     */
    public TenantWorkspaceSummary getWorkspaceSummary(GuardUrlPrincipal principal) {
        try {
            return db.inTenantContext(principal.tenantId(), jdbc -> {
                List<TenantProfile> tenants = jdbc.query(
                        "SELECT id, name, slug, plan_tier, is_active, created_at FROM tenants WHERE id = ? LIMIT 1",
                        (rs, idx) -> {
                            Timestamp created = rs.getTimestamp("created_at");
                            return new TenantProfile(
                                    rs.getString("id"),
                                    rs.getString("name"),
                                    rs.getString("slug"),
                                    rs.getString("plan_tier"),
                                    rs.getBoolean("is_active"),
                                    created != null ? created.toInstant().toString() : Instant.now().toString()
                            );
                        },
                        principal.tenantId()
                );
                if (tenants.isEmpty()) {
                    throw new ApiException(HttpStatus.NOT_FOUND, "Tenant workspace not found");
                }
                List<TenantMemberSummary> members = jdbc.query(
                        "SELECT id, email, oauth_provider, role FROM users ORDER BY email ASC",
                        (rs, idx) -> new TenantMemberSummary(
                                rs.getString("id"),
                                rs.getString("email"),
                                rs.getString("oauth_provider"),
                                rs.getString("role")
                        )
                );
                List<ApiKeySummary> keys = jdbc.query(
                        "SELECT id, key_prefix, scopes, rate_limit_rpm, expires_at, revoked_at "
                                + "FROM api_keys ORDER BY revoked_at NULLS FIRST, key_prefix ASC",
                        (rs, idx) -> {
                            Timestamp exp = rs.getTimestamp("expires_at");
                            Timestamp rev = rs.getTimestamp("revoked_at");
                            return new ApiKeySummary(
                                    rs.getString("id"),
                                    rs.getString("key_prefix"),
                                    readScopes(rs.getArray("scopes")),
                                    rs.getInt("rate_limit_rpm"),
                                    exp != null ? exp.toInstant().toString() : null,
                                    rev != null ? rev.toInstant().toString() : null,
                                    rev == null && (exp == null || exp.toInstant().isAfter(Instant.now()))
                            );
                        }
                );
                return new TenantWorkspaceSummary(tenants.get(0), members, keys);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                var tenant = localStore.ensureTenant(principal);
                TenantProfile prof = new TenantProfile(
                        tenant.id().toString(),
                        tenant.name(),
                        tenant.slug(),
                        tenant.planTier(),
                        tenant.isActive(),
                        tenant.createdAt()
                );
                List<TenantMemberSummary> mems = localStore.listMembers(principal.tenantId()).stream()
                        .map(m -> new TenantMemberSummary(
                                m.id().toString(),
                                m.email(),
                                m.oauthProvider(),
                                m.role()
                        ))
                        .toList();
                List<ApiKeySummary> keys = localStore.listKeys(principal.tenantId()).stream()
                        .map(k -> new ApiKeySummary(
                                k.id().toString(),
                                k.keyPrefix(),
                                k.scopes(),
                                k.rateLimitRpm(),
                                k.expiresAt(),
                                k.revokedAt(),
                                k.revokedAt() == null
                        ))
                        .toList();
                return new TenantWorkspaceSummary(prof, mems, keys);
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while fetching workspace overview"
            );
        }
    }

    /**
     * Updates current organization name or subscription tier (ADMIN only).
     *
     * @param principal verified ADMIN principal
     * @param name optional new display name
     * @param planTier optional new plan tier (free, pro, enterprise)
     * @return updated workspace profile
     */
    public TenantProfile updateCurrentTenant(GuardUrlPrincipal principal, String name, String planTier) {
        requireAdmin(principal, "Only tenant administrators may modify workspace settings");
        String cleanName = (name != null && !name.isBlank()) ? name.trim() : principal.tenantName();
        String cleanPlan = (planTier != null && !planTier.isBlank())
                ? planTier.trim().toLowerCase(Locale.ROOT)
                : principal.planTier();
        if (!ALLOWED_PLANS.contains(cleanPlan)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid plan_tier; allowed: free, pro, enterprise");
        }
        int targetRpm = LocalWorkspaceStore.defaultPlanRateLimit(cleanPlan);
        try {
            TenantProfile updated = db.inTenantContext(principal.tenantId(), jdbc -> {
                jdbc.update(
                        "UPDATE tenants SET name = ?, plan_tier = ? WHERE id = ?",
                        cleanName,
                        cleanPlan,
                        principal.tenantId()
                );
                jdbc.update(
                        "UPDATE api_keys SET rate_limit_rpm = ? WHERE tenant_id = ? AND revoked_at IS NULL",
                        targetRpm,
                        principal.tenantId()
                );
                return jdbc.queryForObject(
                        "SELECT id, name, slug, plan_tier, is_active, created_at FROM tenants WHERE id = ?",
                        (rs, idx) -> {
                            Timestamp created = rs.getTimestamp("created_at");
                            return new TenantProfile(
                                    rs.getString("id"),
                                    rs.getString("name"),
                                    rs.getString("slug"),
                                    rs.getString("plan_tier"),
                                    rs.getBoolean("is_active"),
                                    created != null ? created.toInstant().toString() : Instant.now().toString()
                            );
                        },
                        principal.tenantId()
                );
            });
            auditLogService.record(
                    principal.tenantId(),
                    principal.userId(),
                    "tenant.updated",
                    "tenant:" + principal.tenantSlug(),
                    Map.of("plan_tier", cleanPlan)
            );
            return updated;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.ensureTenant(principal);
                var updated = localStore.updateTenant(principal.tenantId(), cleanName, cleanPlan);
                auditLogService.record(
                        principal.tenantId(),
                        principal.userId(),
                        "tenant.updated",
                        "tenant:" + principal.tenantSlug(),
                        Map.of("plan_tier", cleanPlan)
                );
                return new TenantProfile(
                        updated.id().toString(),
                        updated.name(),
                        updated.slug(),
                        updated.planTier(),
                        updated.isActive(),
                        updated.createdAt()
                );
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while updating tenant"
            );
        }
    }

    /**
     * Creates a new user inside the caller's tenant using RLS enforcement (ADMIN only).
     *
     * @param principal verified ADMIN principal
     * @param email user email address
     * @param role RBAC role (ADMIN, ANALYST, VIEWER)
     * @param password optional initial password (or null when using oauthProvider)
     * @param oauthProvider optional OAuth2 provider identifier
     * @return created user summary
     */
    public TenantMemberSummary createMember(
            GuardUrlPrincipal principal,
            String email,
            String role,
            String password,
            String oauthProvider
    ) {
        requireAdmin(principal, "Only tenant administrators may provision team members");
        if (email == null || email.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Member email is required");
        }
        String normalizedRole = RolePolicy.normalizeRole(role);
        if (normalizedRole == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported role; allowed: ADMIN, ANALYST, VIEWER");
        }
        boolean hasPassword = password != null && password.length() >= 8;
        boolean hasOauth = oauthProvider != null && !oauthProvider.isBlank();
        if (!hasPassword && !hasOauth) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "Provide a password (>= 8 chars) or oauth_provider when provisioning a member"
            );
        }

        String cleanEmail = email.trim().toLowerCase(Locale.ROOT);
        String passwordHash = hasPassword ? apiKeyAuthService.hashPassword(password) : null;
        String cleanOauth = hasOauth ? oauthProvider.trim().toLowerCase(Locale.ROOT) : null;
        UUID newUserId = UUID.randomUUID();

        try {
            db.inTenantContext(principal.tenantId(), jdbc -> jdbc.update(
                    "INSERT INTO users (id, tenant_id, email, password_hash, oauth_provider, role) "
                            + "VALUES (?, ?, ?, ?, ?, ?)",
                    newUserId,
                    principal.tenantId(),
                    cleanEmail,
                    passwordHash,
                    cleanOauth,
                    normalizedRole
            ));
        } catch (DuplicateKeyException ex) {
            throw new ApiException(HttpStatus.CONFLICT, "User already exists in this workspace: " + cleanEmail);
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.ensureTenant(principal);
                var localUser = localStore.createMember(
                        principal.tenantId(),
                        cleanEmail,
                        normalizedRole,
                        password,
                        cleanOauth
                );
                auditLogService.record(
                        principal.tenantId(),
                        principal.userId(),
                        "user.created",
                        "user:" + cleanEmail,
                        Map.of("role", normalizedRole, "oauth_provider", cleanOauth == null ? "password" : cleanOauth)
                );
                return new TenantMemberSummary(
                        localUser.id().toString(),
                        localUser.email(),
                        localUser.oauthProvider(),
                        localUser.role()
                );
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while provisioning user"
            );
        }

        auditLogService.record(
                principal.tenantId(),
                principal.userId(),
                "user.created",
                "user:" + cleanEmail,
                Map.of("role", normalizedRole, "oauth_provider", cleanOauth == null ? "password" : cleanOauth)
        );
        return new TenantMemberSummary(newUserId.toString(), cleanEmail, cleanOauth, normalizedRole);
    }

    /**
     * Updates an existing teammate's RBAC role inside the caller's tenant (ADMIN only),
     * preventing removal of the final workspace administrator.
     *
     * @param principal verified ADMIN principal
     * @param targetUserId target team member UUID
     * @param requestedRole target RBAC role (ADMIN, ANALYST, VIEWER)
     * @return updated member summary
     */
    public TenantMemberSummary updateMemberRole(
            GuardUrlPrincipal principal,
            UUID targetUserId,
            String requestedRole
    ) {
        requireAdmin(principal, "Only tenant administrators may modify member roles");
        String normalizedRole = RolePolicy.normalizeRole(requestedRole);
        if (normalizedRole == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported role; allowed: ADMIN, ANALYST, VIEWER");
        }
        try {
            TenantMemberSummary updated = db.inTenantContext(principal.tenantId(), jdbc -> {
                List<TenantMemberSummary> existing = jdbc.query(
                        "SELECT id, email, oauth_provider, role FROM users WHERE id = ? LIMIT 1",
                        (rs, idx) -> new TenantMemberSummary(
                                rs.getString("id"),
                                rs.getString("email"),
                                rs.getString("oauth_provider"),
                                rs.getString("role")
                        ),
                        targetUserId
                );
                if (existing.isEmpty()) {
                    throw new ApiException(HttpStatus.NOT_FOUND, "Team member not found in this workspace");
                }
                TenantMemberSummary cur = existing.get(0);
                if (RolePolicy.ROLE_ADMIN.equals(cur.role()) && !RolePolicy.ROLE_ADMIN.equals(normalizedRole)) {
                    Integer adminCount = jdbc.queryForObject(
                            "SELECT COUNT(*) FROM users WHERE role = 'ADMIN'",
                            Integer.class
                    );
                    if (adminCount != null && adminCount <= 1) {
                        throw new ApiException(
                                HttpStatus.CONFLICT,
                                "Workspace must retain at least one ADMIN user"
                        );
                    }
                }
                jdbc.update("UPDATE users SET role = ? WHERE id = ?", normalizedRole, targetUserId);
                return new TenantMemberSummary(cur.id(), cur.email(), cur.oauthProvider(), normalizedRole);
            });
            auditLogService.record(
                    principal.tenantId(),
                    principal.userId(),
                    "user.role_updated",
                    "user:" + updated.email(),
                    Map.of("role", normalizedRole)
            );
            return updated;
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.ensureTenant(principal);
                var updated = localStore.updateMemberRole(principal.tenantId(), targetUserId, normalizedRole);
                auditLogService.record(
                        principal.tenantId(),
                        principal.userId(),
                        "user.role_updated",
                        "user:" + updated.email(),
                        Map.of("role", normalizedRole)
                );
                return new TenantMemberSummary(
                        updated.id().toString(),
                        updated.email(),
                        updated.oauthProvider(),
                        updated.role()
                );
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while updating member role"
            );
        }
    }

    /**
     * Generates and stores a new SHA-256 hashed API key under the caller's tenant (ADMIN only).
     *
     * @param principal verified ADMIN principal
     * @param requestedScopes optional list of granted scopes
     * @param requestedRpm optional rate limit RPM
     * @param ttlDays optional expiration horizon in days
     * @return newly created key details including show-once plaintext {@code raw_key}
     */
    public CreatedApiKeyResponse createApiKey(
            GuardUrlPrincipal principal,
            List<String> requestedScopes,
            Integer requestedRpm,
            Integer ttlDays
    ) {
        requireAdmin(principal, "Only tenant administrators may create API keys");
        Set<String> resolvedScopes = validateScopes(requestedScopes);
        int rpm = (requestedRpm != null && requestedRpm > 0 && requestedRpm <= 10000)
                ? requestedRpm
                : 600;
        Instant expiresAt = (ttlDays != null && ttlDays > 0)
                ? Instant.now().plus(ttlDays, ChronoUnit.DAYS)
                : Instant.now().plus(90, ChronoUnit.DAYS);

        ApiKeyAuthService.GeneratedApiKey generated = apiKeyAuthService.generateApiKey();
        UUID keyId = UUID.randomUUID();

        try {
            db.inTenantContext(principal.tenantId(), jdbc -> jdbc.update(
                    "INSERT INTO api_keys (id, tenant_id, key_prefix, key_hash, scopes, rate_limit_rpm, expires_at) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    keyId,
                    principal.tenantId(),
                    generated.keyPrefix(),
                    generated.keyHash(),
                    resolvedScopes.toArray(new String[0]),
                    rpm,
                    Timestamp.from(expiresAt)
            ));
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.ensureTenant(principal);
                var localKey = localStore.issueKeyRecord(
                        principal.tenantId(),
                        resolvedScopes,
                        rpm,
                        (ttlDays != null && ttlDays > 0) ? ttlDays : 90
                );
                auditLogService.record(
                        principal.tenantId(),
                        principal.userId(),
                        "api_key.created",
                        "key:" + localKey.record().keyPrefix(),
                        Map.of("rate_limit_rpm", rpm, "scopes", localKey.record().scopes())
                );
                return new CreatedApiKeyResponse(
                        localKey.record().id().toString(),
                        localKey.record().keyPrefix(),
                        localKey.rawKey(),
                        localKey.record().scopes(),
                        localKey.record().rateLimitRpm(),
                        localKey.record().expiresAt()
                );
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while creating API key"
            );
        }

        auditLogService.record(
                principal.tenantId(),
                principal.userId(),
                "api_key.created",
                "key:" + generated.keyPrefix(),
                Map.of("rate_limit_rpm", rpm, "scopes", resolvedScopes.stream().sorted().toList())
        );
        return new CreatedApiKeyResponse(
                keyId.toString(),
                generated.keyPrefix(),
                generated.rawKey(),
                resolvedScopes.stream().sorted().toList(),
                rpm,
                expiresAt.toString()
        );
    }

    /**
     * Revokes an existing API key belonging strictly to the caller's tenant (ADMIN only).
     *
     * @param principal verified ADMIN principal
     * @param keyId target key UUID
     * @return confirmation metadata
     */
    public Map<String, Object> revokeApiKey(GuardUrlPrincipal principal, UUID keyId) {
        requireAdmin(principal, "Only tenant administrators may revoke API keys");
        try {
            Integer updated = db.inTenantContext(principal.tenantId(), jdbc -> jdbc.update(
                    "UPDATE api_keys SET revoked_at = NOW() WHERE id = ? AND revoked_at IS NULL",
                    keyId
            ));
            if (updated == null || updated == 0) {
                throw new ApiException(HttpStatus.NOT_FOUND, "Active API key not found in this tenant");
            }
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.revokeKey(principal.tenantId(), keyId);
                auditLogService.record(
                        principal.tenantId(),
                        principal.userId(),
                        "api_key.revoked",
                        "key_id:" + keyId,
                        Map.of("status", "revoked")
                );
                return Map.of("revoked", true, "key_id", keyId.toString());
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable while revoking API key"
            );
        }
        auditLogService.record(
                principal.tenantId(),
                principal.userId(),
                "api_key.revoked",
                "key_id:" + keyId,
                Map.of("status", "revoked")
        );
        return Map.of("revoked", true, "key_id", keyId.toString());
    }

    private void requireAdmin(GuardUrlPrincipal principal, String message) {
        if (!RolePolicy.ROLE_ADMIN.equals(principal.role()) && !principal.hasScope("tenant:admin")) {
            throw new ApiException(HttpStatus.FORBIDDEN, message);
        }
    }

    private Set<String> validateScopes(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return RolePolicy.defaultScopes(RolePolicy.ROLE_ANALYST);
        }
        Set<String> clean = new LinkedHashSet<>();
        for (String item : requested) {
            if (item == null || !ALLOWED_SCOPES.contains(item.trim())) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported scope: " + item);
            }
            clean.add(item.trim());
        }
        return clean;
    }

    private List<String> readScopes(Array sqlArray) {
        if (sqlArray == null) {
            return List.of();
        }
        try {
            Object raw = sqlArray.getArray();
            if (raw instanceof String[] strings) {
                return Arrays.stream(strings).sorted().toList();
            }
        } catch (Exception ignore) {
            return List.of();
        }
        return List.of();
    }

    /**
     * Organization summary DTO.
     *
     * @param id tenant UUID
     * @param name organization name
     * @param slug unique slug
     * @param planTier subscription tier
     * @param isActive active flag
     * @param createdAt ISO creation time
     */
    public record TenantProfile(
            String id,
            String name,
            String slug,
            String planTier,
            boolean isActive,
            String createdAt
    ) {
    }

    /**
     * Safe user summary without password hashes.
     *
     * @param id user UUID
     * @param email user email
     * @param oauthProvider OAuth2 provider when SSO-linked
     * @param role RBAC role
     */
    public record TenantMemberSummary(String id, String email, String oauthProvider, String role) {
    }

    /**
     * Safe API key listing entry without SHA-256 digest or secret.
     *
     * @param id key UUID
     * @param keyPrefix non-secret key prefix
     * @param scopes granted permission scopes
     * @param rateLimitRpm quota RPM
     * @param expiresAt ISO expiry timestamp or null
     * @param revokedAt ISO revocation timestamp or null
     * @param active true when non-revoked and unexpired
     */
    public record ApiKeySummary(
            String id,
            String keyPrefix,
            List<String> scopes,
            int rateLimitRpm,
            String expiresAt,
            String revokedAt,
            boolean active
    ) {
    }

    /**
     * Combined workspace view for the Security & Team governance console.
     *
     * @param tenant organization metadata
     * @param members active tenant members
     * @param apiKeys issued tenant API keys
     */
    public record TenantWorkspaceSummary(
            TenantProfile tenant,
            List<TenantMemberSummary> members,
            List<ApiKeySummary> apiKeys
    ) {
    }

    /**
     * Response returned once upon creating a new API key.
     *
     * @param id created key UUID
     * @param keyPrefix identifier prefix
     * @param rawKey plaintext secret displayed once
     * @param scopes granted scopes
     * @param rateLimitRpm quota RPM
     * @param expiresAt ISO expiry timestamp
     */
    public record CreatedApiKeyResponse(
            String id,
            String keyPrefix,
            String rawKey,
            List<String> scopes,
            int rateLimitRpm,
            String expiresAt
    ) {
    }
}
