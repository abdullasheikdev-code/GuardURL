package com.guardurl.controlplane.security;

import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.logging.JsonRedactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Comparator;
import java.util.Deque;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Local in-memory workspace state activated ONLY when {@code guardurl.allow-demo-auth=true}
 * and PostgreSQL is unreachable locally (e.g. Docker Desktop paused on a workstation).
 * Preserves Argon2id password checks, SHA-256 API key validation, RBAC, and tenant isolation.
 */
@Component
public class LocalWorkspaceStore {

    public static final String DEFAULT_DEMO_PASSWORD = "GuardURL-Demo-2026!";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final HexFormat HEX = HexFormat.of();

    private final ControlPlaneProperties properties;
    private final Argon2PasswordEncoder passwordEncoder;

    private final Map<UUID, TenantRecord> tenantsById = new ConcurrentHashMap<>();
    private final Map<String, UUID> tenantIdBySlug = new ConcurrentHashMap<>();
    private final Map<UUID, UserRecord> usersById = new ConcurrentHashMap<>();
    private final Map<String, ApiKeyRecord> keysByHash = new ConcurrentHashMap<>();
    private final Map<UUID, ApiKeyRecord> keysById = new ConcurrentHashMap<>();
    private final Map<UUID, Deque<AuditRecord>> auditByTenant = new ConcurrentHashMap<>();
    private final Map<UUID, ScanRecord> scansById = new ConcurrentHashMap<>();
    private final Map<UUID, Deque<FeedbackRecord>> feedbackByTenant = new ConcurrentHashMap<>();

    /**
     * Initializes local workspace store seeded with non-privileged and admin dev accounts.
     *
     * @param properties control-plane configuration
     */
    public LocalWorkspaceStore(ControlPlaneProperties properties) {
        this.properties = properties;
        this.passwordEncoder = new Argon2PasswordEncoder(16, 32, 4, 65536, 3);
        seedDefaultWorkspaces();
    }

    private void seedDefaultWorkspaces() {
        UUID demoTenantId = UUID.fromString("11111111-1111-4111-8111-111111111111");
        TenantRecord demoTenant = new TenantRecord(
                demoTenantId,
                "GuardURL Enterprise SOC",
                "demo-soc",
                "enterprise",
                true,
                Instant.now().toString()
        );
        tenantsById.put(demoTenantId, demoTenant);
        tenantIdBySlug.put("demo-soc", demoTenantId);

        String defaultHash = passwordEncoder.encode(DEFAULT_DEMO_PASSWORD);
        seedUser(
                UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                demoTenantId,
                "admin@demo-soc.guardurl.local",
                defaultHash,
                null,
                RolePolicy.ROLE_ADMIN
        );
        seedUser(
                UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                demoTenantId,
                "analyst@demo-soc.guardurl.local",
                defaultHash,
                null,
                RolePolicy.ROLE_ANALYST
        );

        UUID acmeId = UUID.fromString("22222222-2222-4222-8222-222222222222");
        TenantRecord acmeTenant = new TenantRecord(
                acmeId,
                "ACME FinTech Group",
                "acme-fintech",
                "pro",
                true,
                Instant.now().toString()
        );
        tenantsById.put(acmeId, acmeTenant);
        tenantIdBySlug.put("acme-fintech", acmeId);
        seedUser(
                UUID.fromString("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
                acmeId,
                "viewer@acme-fintech.guardurl.local",
                defaultHash,
                null,
                RolePolicy.ROLE_VIEWER
        );

        recordAudit(
                demoTenantId,
                UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                "workspace.initialized",
                "tenant:demo-soc",
                Map.of("mode", "local_session_fallback")
        );
    }

    private void seedUser(
            UUID userId,
            UUID tenantId,
            String email,
            String passwordHash,
            String oauthProvider,
            String role
    ) {
        usersById.put(userId, new UserRecord(userId, tenantId, email, passwordHash, oauthProvider, role));
    }

    /**
     * Checks whether local fallback mode is permitted when PostgreSQL is unavailable.
     *
     * @return true only in local dev / demo-enabled mode
     */
    public boolean isFallbackPermitted() {
        return properties.isAllowDemoAuth();
    }

    /**
     * Looks up and verifies an email/password account in the local workspace registry.
     *
     * @param email user email
     * @param password plaintext password verified via Argon2id
     * @param tenantSlug optional workspace slug filter
     * @return authenticated user + tenant pair
     */
    public AuthenticatedLocalUser authenticatePassword(String email, String password, String tenantSlug) {
        String cleanEmail = email.trim().toLowerCase(Locale.ROOT);
        UUID filterTenantId = null;
        if (tenantSlug != null && !tenantSlug.isBlank()) {
            filterTenantId = tenantIdBySlug.get(tenantSlug.trim().toLowerCase(Locale.ROOT));
            if (filterTenantId == null) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid email or password credentials");
            }
        }
        UUID finalFilter = filterTenantId;
        UserRecord found = usersById.values().stream()
                .filter(u -> u.email().equals(cleanEmail))
                .filter(u -> finalFilter == null || u.tenantId().equals(finalFilter))
                .findFirst()
                .orElse(null);

        if (found == null || found.passwordHash() == null
                || !passwordEncoder.matches(password, found.passwordHash())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid email or password credentials");
        }
        TenantRecord tenant = tenantsById.get(found.tenantId());
        if (tenant == null || !tenant.isActive()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Organization workspace is suspended");
        }
        return new AuthenticatedLocalUser(found, tenant);
    }

    /**
     * Creates a new tenant organization, initial ADMIN account, and SHA-256 hashed API key locally.
     *
     * @param orgName display name
     * @param slug unique slug
     * @param planTier subscription tier
     * @param adminEmail administrator email
     * @param password plaintext password
     * @param rateLimitRpm plan quota
     * @return created entities and show-once plaintext API key
     */
    public CreatedLocalOrg registerOrganization(
            String orgName,
            String slug,
            String planTier,
            String adminEmail,
            String password,
            int rateLimitRpm
    ) {
        if (tenantIdBySlug.containsKey(slug)) {
            throw new ApiException(HttpStatus.CONFLICT, "Organization slug already exists: " + slug);
        }
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        TenantRecord tenant = new TenantRecord(tenantId, orgName, slug, planTier, true, Instant.now().toString());
        tenantsById.put(tenantId, tenant);
        tenantIdBySlug.put(slug, tenantId);

        String cleanEmail = adminEmail.trim().toLowerCase(Locale.ROOT);
        UserRecord admin = new UserRecord(
                userId,
                tenantId,
                cleanEmail,
                passwordEncoder.encode(password),
                null,
                RolePolicy.ROLE_ADMIN
        );
        usersById.put(userId, admin);

        Set<String> scopes = RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN);
        CreatedLocalKey key = issueKeyRecord(tenantId, scopes, rateLimitRpm, 90);
        return new CreatedLocalOrg(tenant, admin, key.rawKey(), key.record().keyPrefix());
    }

    /**
     * Provisions a new organization via verified OAuth2/OIDC onboarding with the caller as ADMIN.
     *
     * @param orgName display name
     * @param slug unique slug
     * @param planTier subscription tier
     * @param adminEmail verified OAuth email
     * @param provider SSO provider (google, github, okta)
     * @param rateLimitRpm plan quota
     * @return created entities and show-once plaintext API key
     */
    public CreatedLocalOrg registerOAuthOrganization(
            String orgName,
            String slug,
            String planTier,
            String adminEmail,
            String provider,
            int rateLimitRpm
    ) {
        if (tenantIdBySlug.containsKey(slug)) {
            throw new ApiException(HttpStatus.CONFLICT, "Organization slug already exists: " + slug);
        }
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        TenantRecord tenant = new TenantRecord(tenantId, orgName, slug, planTier, true, Instant.now().toString());
        tenantsById.put(tenantId, tenant);
        tenantIdBySlug.put(slug, tenantId);

        String cleanEmail = adminEmail.trim().toLowerCase(Locale.ROOT);
        UserRecord admin = new UserRecord(
                userId,
                tenantId,
                cleanEmail,
                null,
                provider,
                RolePolicy.ROLE_ADMIN
        );
        usersById.put(userId, admin);

        Set<String> scopes = RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN);
        CreatedLocalKey key = issueKeyRecord(tenantId, scopes, rateLimitRpm, 90);
        return new CreatedLocalOrg(tenant, admin, key.rawKey(), key.record().keyPrefix());
    }

    /**
     * Resolves or provisions an SSO user cleanly inside an active local tenant workspace.
     *
     * @param provider SSO provider (google, github, okta)
     * @param email user email
     * @param tenantSlug target workspace slug (defaults to demo-soc)
     * @return user + tenant pair
     */
    public AuthenticatedLocalUser resolveOrProvisionOAuth(String provider, String email, String tenantSlug) {
        String cleanEmail = email.trim().toLowerCase(Locale.ROOT);
        String resolvedSlug = (tenantSlug != null && !tenantSlug.isBlank())
                ? tenantSlug.trim().toLowerCase(Locale.ROOT)
                : "demo-soc";
        UUID tenantId = tenantIdBySlug.get(resolvedSlug);
        if (tenantId == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Workspace not found: " + resolvedSlug);
        }
        TenantRecord tenant = tenantsById.get(tenantId);
        UserRecord existing = usersById.values().stream()
                .filter(u -> u.tenantId().equals(tenantId) && u.email().equals(cleanEmail))
                .findFirst()
                .orElse(null);
        if (existing != null) {
            return new AuthenticatedLocalUser(existing, tenant);
        }
        UUID newId = UUID.randomUUID();
        UserRecord created = new UserRecord(
                newId,
                tenantId,
                cleanEmail,
                null,
                provider,
                RolePolicy.ROLE_ANALYST
        );
        usersById.put(newId, created);
        return new AuthenticatedLocalUser(created, tenant);
    }

    /**
     * Authenticates a raw API key by SHA-256 lookup inside local key registry.
     *
     * @param rawApiKey plaintext secret key
     * @return verified principal or null when unknown
     */
    public GuardUrlPrincipal authenticateApiKey(String rawApiKey) {
        String hash = sha256Hex(rawApiKey.trim());
        ApiKeyRecord rec = keysByHash.get(hash);
        if (rec == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid API key");
        }
        if (rec.revokedAt() != null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "API key has been revoked");
        }
        if (rec.expiresAt() != null && Instant.parse(rec.expiresAt()).isBefore(Instant.now())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "API key has expired");
        }
        TenantRecord tenant = tenantsById.get(rec.tenantId());
        if (tenant == null || !tenant.isActive()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Tenant account is suspended");
        }
        Set<String> scopes = Set.copyOf(rec.scopes());
        String role = deriveRole(scopes);
        String actorId = "apikey:" + rec.keyPrefix();
        return new GuardUrlPrincipal(
                tenant.id(),
                tenant.slug(),
                tenant.name(),
                tenant.planTier(),
                GuardUrlPrincipal.deterministicActorUuid(actorId),
                actorId,
                role,
                scopes,
                rec.keyPrefix(),
                rec.rateLimitRpm(),
                "api_key",
                null
        );
    }

    /**
     * Issues and stores a SHA-256 hashed API key in the local store.
     *
     * @param tenantId owner tenant UUID
     * @param scopes granted scopes
     * @param rpm RPM quota
     * @param ttlDays expiration horizon
     * @return key metadata + show-once raw key
     */
    public CreatedLocalKey issueKeyRecord(UUID tenantId, Set<String> scopes, int rpm, int ttlDays) {
        byte[] randomBytes = new byte[27];
        SECURE_RANDOM.nextBytes(randomBytes);
        String rawKey = "gurl_live_" + URL_ENCODER.encodeToString(randomBytes);
        String prefix = rawKey.length() >= 16 ? rawKey.substring(0, 16) : rawKey;
        String hash = sha256Hex(rawKey);
        UUID keyId = UUID.randomUUID();
        String expiresIso = Instant.now().plus(ttlDays, ChronoUnit.DAYS).toString();
        ApiKeyRecord record = new ApiKeyRecord(
                keyId,
                tenantId,
                prefix,
                hash,
                scopes.stream().sorted().toList(),
                rpm,
                expiresIso,
                null
        );
        keysById.put(keyId, record);
        keysByHash.put(hash, record);
        return new CreatedLocalKey(rawKey, record);
    }

    /**
     * Marks an API key belonging to the caller's tenant as revoked.
     *
     * @param tenantId caller tenant UUID
     * @param keyId key UUID
     */
    public void revokeKey(UUID tenantId, UUID keyId) {
        ApiKeyRecord existing = keysById.get(keyId);
        if (existing == null || !existing.tenantId().equals(tenantId) || existing.revokedAt() != null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Active API key not found in this workspace");
        }
        ApiKeyRecord updated = new ApiKeyRecord(
                existing.id(),
                existing.tenantId(),
                existing.keyPrefix(),
                existing.keyHash(),
                existing.scopes(),
                existing.rateLimitRpm(),
                existing.expiresAt(),
                Instant.now().toString()
        );
        keysById.put(keyId, updated);
        keysByHash.put(updated.keyHash(), updated);
    }

    /**
     * Returns tenant metadata, provisioning defaults cleanly for signed-in demo tenants if absent.
     *
     * @param principal authenticated principal
     * @return tenant record
     */
    public TenantRecord ensureTenant(GuardUrlPrincipal principal) {
        return tenantsById.computeIfAbsent(
                principal.tenantId(),
                id -> new TenantRecord(
                        id,
                        principal.tenantName(),
                        principal.tenantSlug(),
                        principal.planTier(),
                        true,
                        Instant.now().toString()
                )
        );
    }

    /**
     * Updates a local tenant display name or tier.
     *
     * @param tenantId tenant UUID
     * @param name new name
     * @param planTier new plan
     * @return updated record
     */
    public TenantRecord updateTenant(UUID tenantId, String name, String planTier) {
        TenantRecord cur = tenantsById.get(tenantId);
        if (cur == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Workspace not found");
        }
        TenantRecord next = new TenantRecord(cur.id(), name, cur.slug(), planTier, cur.isActive(), cur.createdAt());
        tenantsById.put(tenantId, next);
        int targetRpm = defaultPlanRateLimit(planTier);
        for (Map.Entry<UUID, ApiKeyRecord> entry : keysById.entrySet()) {
            ApiKeyRecord rec = entry.getValue();
            if (rec.tenantId().equals(tenantId) && rec.revokedAt() == null) {
                ApiKeyRecord scaled = new ApiKeyRecord(
                        rec.id(),
                        rec.tenantId(),
                        rec.keyPrefix(),
                        rec.keyHash(),
                        rec.scopes(),
                        targetRpm,
                        rec.expiresAt(),
                        rec.revokedAt()
                );
                keysById.put(rec.id(), scaled);
                keysByHash.put(rec.keyHash(), scaled);
            }
        }
        return next;
    }

    /**
     * Maps strategic SaaS subscription tier to default RPM allowance.
     *
     * @param planTier workspace plan tier (free, pro, enterprise)
     * @return requests per minute allowance
     */
    public static int defaultPlanRateLimit(String planTier) {
        if ("enterprise".equalsIgnoreCase(planTier)) {
            return 5000;
        }
        if ("pro".equalsIgnoreCase(planTier)) {
            return 600;
        }
        return 60;
    }

    /**
     * Creates a member inside a local workspace.
     *
     * @param tenantId tenant UUID
     * @param email member email
     * @param role RBAC role
     * @param rawPassword optional password
     * @param oauthProvider optional SSO provider
     * @return created user record
     */
    public UserRecord createMember(
            UUID tenantId,
            String email,
            String role,
            String rawPassword,
            String oauthProvider
    ) {
        String cleanEmail = email.trim().toLowerCase(Locale.ROOT);
        boolean dup = usersById.values().stream()
                .anyMatch(u -> u.tenantId().equals(tenantId) && u.email().equals(cleanEmail));
        if (dup) {
            throw new ApiException(HttpStatus.CONFLICT, "User already exists in this workspace: " + cleanEmail);
        }
        UUID userId = UUID.randomUUID();
        String hash = (rawPassword != null && !rawPassword.isBlank()) ? passwordEncoder.encode(rawPassword) : null;
        UserRecord rec = new UserRecord(userId, tenantId, cleanEmail, hash, oauthProvider, role);
        usersById.put(userId, rec);
        return rec;
    }

    public List<UserRecord> listMembers(UUID tenantId) {
        return usersById.values().stream()
                .filter(u -> u.tenantId().equals(tenantId))
                .sorted(Comparator.comparing(UserRecord::email))
                .toList();
    }

    /**
     * Updates a user's RBAC role inside a local workspace while keeping at least one ADMIN.
     *
     * @param tenantId target tenant
     * @param targetUserId user UUID
     * @param newRole normalized RBAC role
     * @return updated user record
     */
    public UserRecord updateMemberRole(UUID tenantId, UUID targetUserId, String newRole) {
        UserRecord existing = usersById.get(targetUserId);
        if (existing == null || !existing.tenantId().equals(tenantId)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Team member not found in this workspace");
        }
        if (RolePolicy.ROLE_ADMIN.equals(existing.role()) && !RolePolicy.ROLE_ADMIN.equals(newRole)) {
            long adminCount = usersById.values().stream()
                    .filter(u -> u.tenantId().equals(tenantId) && RolePolicy.ROLE_ADMIN.equals(u.role()))
                    .count();
            if (adminCount <= 1) {
                throw new ApiException(
                        HttpStatus.CONFLICT,
                        "Workspace must retain at least one ADMIN user"
                );
            }
        }
        UserRecord updated = new UserRecord(
                existing.id(),
                existing.tenantId(),
                existing.email(),
                existing.passwordHash(),
                existing.oauthProvider(),
                newRole
        );
        usersById.put(targetUserId, updated);
        return updated;
    }

    /**
     * Lists local dev workspaces along with non-secret member and admin identity metadata.
     *
     * @return sorted list of workspaces
     */
    public List<TenantRecord> listTenants() {
        return tenantsById.values().stream()
                .sorted(Comparator.comparing(TenantRecord::slug))
                .toList();
    }

    public List<ApiKeyRecord> listKeys(UUID tenantId) {
        return keysById.values().stream()
                .filter(k -> k.tenantId().equals(tenantId))
                .sorted(Comparator.comparing(ApiKeyRecord::keyPrefix))
                .toList();
    }

    /**
     * Records a sanitized audit log entry per tenant in a bounded memory queue.
     *
     * @param tenantId owner tenant
     * @param actorId actor UUID
     * @param action action label
     * @param target target string
     * @param metadata redacted metadata map
     */
    public void recordAudit(
            UUID tenantId,
            UUID actorId,
            String action,
            String target,
            Map<String, Object> metadata
    ) {
        Deque<AuditRecord> queue = auditByTenant.computeIfAbsent(tenantId, id -> new ConcurrentLinkedDeque<>());
        queue.addFirst(new AuditRecord(
                UUID.randomUUID().toString(),
                tenantId.toString(),
                actorId.toString(),
                action,
                JsonRedactor.redactText(target),
                JsonRedactor.sanitizeMap(metadata),
                Instant.now().toString()
        ));
        while (queue.size() > 150) {
            queue.pollLast();
        }
    }

    public List<AuditRecord> listAudits(UUID tenantId, int limit) {
        Deque<AuditRecord> queue = auditByTenant.get(tenantId);
        if (queue == null) {
            return List.of();
        }
        return queue.stream().limit(limit).toList();
    }

    /**
     * Records a fast-path scan summary in local store so analyst feedback works end-to-end.
     *
     * @param tenantId owner tenant UUID
     * @param scanId scan UUID
     * @param urlHash 64-hex URL hash
     */
    public void recordScan(UUID tenantId, UUID scanId, String urlHash) {
        scansById.put(scanId, new ScanRecord(scanId, tenantId, urlHash, Instant.now().toString()));
    }

    /**
     * Saves analyst feedback locally scoped strictly by {@code tenantId}.
     *
     * @param tenantId owner tenant
     * @param scanId scan UUID
     * @param label feedback label
     * @param notes sanitized notes
     * @param kafkaStatus Kafka delivery status
     * @return saved feedback entry
     */
    public FeedbackRecord saveFeedback(
            UUID tenantId,
            UUID scanId,
            String label,
            String notes,
            String kafkaStatus
    ) {
        ScanRecord scan = scansById.get(scanId);
        String urlHash = scan != null && scan.tenantId().equals(tenantId)
                ? scan.urlHash()
                : sha256Hex(scanId.toString());
        if (scan != null && !scan.tenantId().equals(tenantId)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Scan report not found inside current tenant scope");
        }
        FeedbackRecord rec = new FeedbackRecord(
                UUID.randomUUID().toString(),
                scanId.toString(),
                urlHash,
                label,
                notes,
                kafkaStatus,
                Instant.now().toString()
        );
        Deque<FeedbackRecord> queue = feedbackByTenant.computeIfAbsent(tenantId, id -> new ConcurrentLinkedDeque<>());
        queue.addFirst(rec);
        while (queue.size() > 100) {
            queue.pollLast();
        }
        return rec;
    }

    public List<FeedbackRecord> listFeedback(UUID tenantId, int limit) {
        Deque<FeedbackRecord> queue = feedbackByTenant.get(tenantId);
        if (queue == null) {
            return List.of();
        }
        return queue.stream().limit(limit).toList();
    }

    private String deriveRole(Set<String> scopes) {
        if (scopes.contains("tenant:admin") || scopes.contains("admin:model") || scopes.contains("admin:bloom")) {
            return RolePolicy.ROLE_ADMIN;
        }
        if (scopes.contains("scan:write")) {
            return RolePolicy.ROLE_ANALYST;
        }
        return RolePolicy.ROLE_VIEWER;
    }

    private static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public record TenantRecord(
            UUID id,
            String name,
            String slug,
            String planTier,
            boolean isActive,
            String createdAt
    ) {
    }

    public record UserRecord(
            UUID id,
            UUID tenantId,
            String email,
            String passwordHash,
            String oauthProvider,
            String role
    ) {
    }

    public record ApiKeyRecord(
            UUID id,
            UUID tenantId,
            String keyPrefix,
            String keyHash,
            List<String> scopes,
            int rateLimitRpm,
            String expiresAt,
            String revokedAt
    ) {
    }

    public record AuditRecord(
            String id,
            String tenantId,
            String actorId,
            String action,
            String targetResource,
            Map<String, Object> metadata,
            String createdAt
    ) {
    }

    public record ScanRecord(UUID scanId, UUID tenantId, String urlHash, String createdAt) {
    }

    public record FeedbackRecord(
            String feedbackId,
            String scanId,
            String urlHash,
            String trueLabel,
            String notes,
            String kafkaStatus,
            String occurredAt
    ) {
    }

    public record AuthenticatedLocalUser(UserRecord user, TenantRecord tenant) {
    }

    public record CreatedLocalKey(String rawKey, ApiKeyRecord record) {
    }

    public record CreatedLocalOrg(TenantRecord tenant, UserRecord admin, String rawApiKey, String keyPrefix) {
    }
}
