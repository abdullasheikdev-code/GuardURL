package com.guardurl.controlplane.service;

import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.config.SchemaBootstrapService;
import com.guardurl.controlplane.security.ApiKeyAuthService;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.TenantDbExecutor;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

/**
 * Handles PostgreSQL Argon2id login, self-serve enterprise organization onboarding,
 * OAuth2/OIDC SSO exchange, API key session exchange, and gated local demo sessions.
 */
@Service
public class AuthGatewayService {

    private static final Set<String> ALLOWED_PLANS = Set.of("free", "pro", "enterprise");
    private static final Set<String> ALLOWED_OAUTH_PROVIDERS = Set.of("google", "github", "okta");

    private static final Map<String, DemoProfileSpec> DEMO_PROFILES = Map.of(
            "soc_analyst", new DemoProfileSpec(
                    UUID.fromString("11111111-1111-4111-8111-111111111111"),
                    "demo-soc",
                    "GuardURL Demo SOC",
                    "enterprise",
                    "analyst@demo-soc.guardurl.local",
                    RolePolicy.ROLE_ANALYST,
                    "demo_soc_anl",
                    5000
            ),
            "soc_admin", new DemoProfileSpec(
                    UUID.fromString("11111111-1111-4111-8111-111111111111"),
                    "demo-soc",
                    "GuardURL Demo SOC",
                    "enterprise",
                    "admin@demo-soc.guardurl.local",
                    RolePolicy.ROLE_ADMIN,
                    "demo_soc_adm",
                    5000
            ),
            "tenant_b_viewer", new DemoProfileSpec(
                    UUID.fromString("22222222-2222-4222-8222-222222222222"),
                    "acme-fintech",
                    "Acme Fintech Corp",
                    "pro",
                    "viewer@acme-fintech.guardurl.local",
                    RolePolicy.ROLE_VIEWER,
                    "demo_acme_vw",
                    600
            )
    );

    private final TenantDbExecutor db;
    private final ApiKeyAuthService apiKeyAuthService;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;
    private final ControlPlaneProperties properties;
    private final LocalWorkspaceStore localStore;

    /**
     * Initializes authentication and onboarding gateway service without local fallback.
     *
     * @param db database executor
     * @param apiKeyAuthService API key and Argon2id verification service
     * @param jwtService JWT signer and verifier
     * @param auditLogService tenant audit log writer
     * @param properties control-plane properties
     */
    public AuthGatewayService(
            TenantDbExecutor db,
            ApiKeyAuthService apiKeyAuthService,
            JwtService jwtService,
            AuditLogService auditLogService,
            ControlPlaneProperties properties
    ) {
        this(db, apiKeyAuthService, jwtService, auditLogService, properties, null);
    }

    /**
     * Initializes authentication and onboarding gateway service with optional local dev fallback.
     *
     * @param db database executor
     * @param apiKeyAuthService API key and Argon2id verification service
     * @param jwtService JWT signer and verifier
     * @param auditLogService tenant audit log writer
     * @param properties control-plane properties
     * @param localStore local workspace fallback when PostgreSQL is offline in dev mode
     */
    @Autowired
    public AuthGatewayService(
            TenantDbExecutor db,
            ApiKeyAuthService apiKeyAuthService,
            JwtService jwtService,
            AuditLogService auditLogService,
            ControlPlaneProperties properties,
            LocalWorkspaceStore localStore
    ) {
        this.db = db;
        this.apiKeyAuthService = apiKeyAuthService;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
        this.properties = properties;
        this.localStore = localStore;
    }

    private SchemaBootstrapService schemaBootstrapService;

    @Autowired(required = false)
    public void setSchemaBootstrapService(SchemaBootstrapService schemaBootstrapService) {
        this.schemaBootstrapService = schemaBootstrapService;
    }

    private void ensureSchemaReady() {
        if (schemaBootstrapService != null && !schemaBootstrapService.isSchemaReady()) {
            schemaBootstrapService.ensureInitialized();
        }
    }

    /**
     * Authenticates a PostgreSQL user with Argon2id password verification and returns a signed JWT.
     *
     * @param email user email address
     * @param password plaintext password
     * @param tenantSlug optional tenant slug when user exists in multiple organizations
     * @return minted session token payload
     */
    public AuthSessionResponse loginWithPassword(String email, String password, String tenantSlug) {
        if (email == null || email.isBlank() || password == null || password.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Email and password are required");
        }
        String cleanEmail = email.trim().toLowerCase(Locale.ROOT);
        UserRow user = authenticateUser(cleanEmail, password, tenantSlug);
        if (!user.tenantActive()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Organization workspace is suspended");
        }

        Set<String> scopes = RolePolicy.defaultScopes(user.role());
        int planRpm = resolvePlanRpm(user.planTier());
        JwtService.IssuedToken issued = jwtService.issueToken(
                user.tenantId(),
                user.tenantSlug(),
                user.tenantName(),
                user.planTier(),
                user.userId(),
                user.email(),
                user.role(),
                scopes,
                "user_" + user.tenantSlug(),
                planRpm,
                null
        );
        auditLogService.record(
                user.tenantId(),
                user.userId(),
                "auth.login",
                "user:" + user.email(),
                Map.of("auth_method", "password", "role", user.role())
        );
        return buildSessionResponse(
                issued,
                user.tenantId(),
                user.tenantSlug(),
                user.tenantName(),
                user.planTier(),
                user.userId(),
                user.email(),
                user.role(),
                scopes,
                planRpm,
                "password",
                null
        );
    }

    /**
     * Registers a new tenant organization, initial ADMIN user, and initial SHA-256 hashed API key.
     *
     * @param orgName organization display name
     * @param requestedSlug optional custom organization slug
     * @param requestedPlan optional plan tier (free, pro, enterprise)
     * @param adminEmail administrator email
     * @param password administrator password
     * @return signed session plus show-once plaintext initial API key
     */
    public AuthSessionResponse registerOrganization(
            String orgName,
            String requestedSlug,
            String requestedPlan,
            String adminEmail,
            String password
    ) {
        if (orgName == null || orgName.isBlank() || adminEmail == null || adminEmail.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Organization name and admin email are required");
        }
        if (password == null || password.length() < 8) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Password must be at least 8 characters");
        }

        String normalizedSlug = buildSlug(requestedSlug != null && !requestedSlug.isBlank() ? requestedSlug : orgName);
        String normalizedEmail = adminEmail.trim().toLowerCase(Locale.ROOT);
        String planTier = normalizePlan(requestedPlan);
        String passwordHash = apiKeyAuthService.hashPassword(password);
        ApiKeyAuthService.GeneratedApiKey generatedKey = apiKeyAuthService.generateApiKey();

        final UUID initialTenantId = UUID.randomUUID();
        final UUID initialUserId = UUID.randomUUID();
        final UUID keyId = UUID.randomUUID();
        Set<String> adminScopes = RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN);
        int rateLimitRpm = resolvePlanRpm(planTier);

        UUID effectiveTenantId = initialTenantId;
        UUID effectiveUserId = initialUserId;
        String rawKeyToReturn = generatedKey.rawKey();
        String keyPrefixToIssue = generatedKey.keyPrefix();

        try {
            ensureSchemaReady();
            db.asPlatform(jdbc -> {
                Integer slugMatches = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tenants WHERE slug = ?",
                        Integer.class,
                        normalizedSlug
                );
                if (slugMatches != null && slugMatches > 0) {
                    throw new ApiException(
                            HttpStatus.CONFLICT,
                            "Organization slug already exists: " + normalizedSlug
                    );
                }

                jdbc.update(
                        "INSERT INTO tenants (id, name, slug, plan_tier, is_active) VALUES (?, ?, ?, ?, TRUE)",
                        initialTenantId,
                        orgName.trim(),
                        normalizedSlug,
                        planTier
                );
                jdbc.update(
                        "INSERT INTO users (id, tenant_id, email, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                        initialUserId,
                        initialTenantId,
                        normalizedEmail,
                        passwordHash,
                        RolePolicy.ROLE_ADMIN
                );
                jdbc.update(
                        "INSERT INTO api_keys (id, tenant_id, key_prefix, key_hash, scopes, rate_limit_rpm) "
                                + "VALUES (?, ?, ?, ?, ?, ?)",
                        keyId,
                        initialTenantId,
                        generatedKey.keyPrefix(),
                        generatedKey.keyHash(),
                        adminScopes.toArray(new String[0]),
                        rateLimitRpm
                );
                return null;
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                LocalWorkspaceStore.CreatedLocalOrg localOrg = localStore.registerOrganization(
                        orgName.trim(),
                        normalizedSlug,
                        planTier,
                        normalizedEmail,
                        password,
                        rateLimitRpm
                );
                effectiveTenantId = localOrg.tenant().id();
                effectiveUserId = localOrg.admin().id();
                rawKeyToReturn = localOrg.rawApiKey();
                keyPrefixToIssue = localOrg.keyPrefix();
            } else {
                throw new ApiException(
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "PostgreSQL database unavailable while onboarding organization"
                );
            }
        }

        JwtService.IssuedToken issued = jwtService.issueToken(
                effectiveTenantId,
                normalizedSlug,
                orgName.trim(),
                planTier,
                effectiveUserId,
                normalizedEmail,
                RolePolicy.ROLE_ADMIN,
                adminScopes,
                keyPrefixToIssue,
                rateLimitRpm,
                null
        );
        auditLogService.record(
                effectiveTenantId,
                effectiveUserId,
                "tenant.registered",
                "tenant:" + normalizedSlug,
                Map.of("plan_tier", planTier, "initial_key_prefix", keyPrefixToIssue)
        );
        return buildSessionResponse(
                issued,
                effectiveTenantId,
                normalizedSlug,
                orgName.trim(),
                planTier,
                effectiveUserId,
                normalizedEmail,
                RolePolicy.ROLE_ADMIN,
                adminScopes,
                rateLimitRpm,
                "register",
                rawKeyToReturn
        );
    }

    /**
     * Reports live OAuth2/OIDC configuration status for Google, GitHub, and Okta plus gated dev
     * workspace directory metadata so the UI accurately distinguishes real OAuth from local dev SSO.
     *
     * @return provider configuration and optional dev workspace directory
     */
    public Map<String, Object> getAuthProvidersSummary() {
        String gwBase = stripTrailingSlash(properties.getPublicGatewayOrigin());
        Map<String, Object> providers = new LinkedHashMap<>();

        boolean googleOk = OAuth2ProviderService.isProviderConfigured("google", properties);
        providers.put("google", providerMeta(
                "google",
                googleOk,
                gwBase + "/api/v1/auth/oauth2/callback/google",
                List.of("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
        ));

        boolean githubOk = OAuth2ProviderService.isProviderConfigured("github", properties);
        providers.put("github", providerMeta(
                "github",
                githubOk,
                gwBase + "/api/v1/auth/oauth2/callback/github",
                List.of("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET")
        ));

        boolean oktaOk = OAuth2ProviderService.isProviderConfigured("okta", properties);
        providers.put("okta", providerMeta(
                "okta",
                oktaOk,
                gwBase + "/api/v1/auth/oauth2/callback/okta",
                List.of("OKTA_ISSUER", "OKTA_CLIENT_ID", "OKTA_CLIENT_SECRET")
        ));

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("allow_demo_auth", properties.isAllowDemoAuth());
        result.put("providers", providers);
        result.put("workspaces", properties.isAllowDemoAuth() ? listDirectoryWorkspaces() : List.of());
        return result;
    }

    /**
     * Backward-compatible 4-argument OAuth2 exchange entry point.
     *
     * @param provider OAuth2 provider name (google, github, okta)
     * @param email user email claim for local SSO federation bridge
     * @param tenantSlug optional target organization slug
     * @param externalIdToken optional OIDC ID token verified against JWK Set URI
     * @return signed session token payload
     */
    public AuthSessionResponse oauth2SsoExchange(
            String provider,
            String email,
            String tenantSlug,
            String externalIdToken
    ) {
        return oauth2SsoExchange(provider, email, tenantSlug, externalIdToken, "join", null, null);
    }

    /**
     * Exchanges either an external verified OIDC ID token or a controlled local OAuth2 SSO assertion
     * (when local dev SSO federation is enabled) for a scoped GuardURL session JWT.
     *
     * @param provider OAuth2 provider name (google, github, okta)
     * @param email user email claim for local SSO federation bridge
     * @param tenantSlug optional target organization slug
     * @param externalIdToken optional OIDC ID token verified against JWK Set URI
     * @param workspaceMode "join" an existing tenant or "create" a personal/corporate tenant as ADMIN
     * @param organizationName new workspace name when workspaceMode="create"
     * @param planTier subscription tier when workspaceMode="create"
     * @return signed session token payload
     */
    public AuthSessionResponse oauth2SsoExchange(
            String provider,
            String email,
            String tenantSlug,
            String externalIdToken,
            String workspaceMode,
            String organizationName,
            String planTier
    ) {
        String normalizedProvider = normalizeOauthProvider(provider);
        String resolvedEmail = email;
        if (externalIdToken != null && !externalIdToken.isBlank()) {
            Jwt decoded = jwtService.decodeExternalOidcToken(externalIdToken);
            String tokenEmail = decoded.getClaimAsString("email");
            if (tokenEmail == null || tokenEmail.isBlank()) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Verified OIDC token contains no email claim");
            }
            resolvedEmail = tokenEmail;
        } else if (!properties.isAllowDemoAuth()) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "Direct OAuth2 bridge is disabled when demo auth is off; supply a signed OIDC id_token"
            );
        }

        if (resolvedEmail == null || resolvedEmail.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Email or verified OIDC id_token is required");
        }
        return issueOAuthSessionFromVerifiedProvider(
                normalizedProvider,
                resolvedEmail,
                tenantSlug,
                workspaceMode,
                organizationName,
                planTier,
                externalIdToken != null && !externalIdToken.isBlank() ? "oidc_token" : "oauth2_" + normalizedProvider
        );
    }

    /**
     * Issues a scoped GuardURL session JWT after provider identity verification (real OAuth2 callback
     * or explicitly enabled dev sandbox bridge), optionally provisioning a new organization with the
     * caller as ADMIN.
     *
     * @param provider normalized provider name (google, github, okta)
     * @param verifiedEmail verified user email
     * @param tenantSlug target organization slug when joining
     * @param workspaceMode "join" or "create"
     * @param organizationName organization display name when creating
     * @param planTier plan tier when creating
     * @param authMethod audit/response auth method identifier
     * @return signed session token payload
     */
    public AuthSessionResponse issueOAuthSessionFromVerifiedProvider(
            String provider,
            String verifiedEmail,
            String tenantSlug,
            String workspaceMode,
            String organizationName,
            String planTier,
            String authMethod
    ) {
        String normalizedProvider = normalizeOauthProvider(provider);
        String cleanEmail = verifiedEmail.trim().toLowerCase(Locale.ROOT);
        if ("create".equalsIgnoreCase(workspaceMode)) {
            return createOrganizationViaOAuth(
                    normalizedProvider,
                    cleanEmail,
                    organizationName,
                    tenantSlug,
                    planTier,
                    authMethod
            );
        }

        UserRow user = resolveOrProvisionOAuthUser(normalizedProvider, cleanEmail, tenantSlug);
        if (!user.tenantActive()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Organization workspace is suspended");
        }

        Set<String> scopes = RolePolicy.defaultScopes(user.role());
        int planRpm = resolvePlanRpm(user.planTier());
        JwtService.IssuedToken issued = jwtService.issueToken(
                user.tenantId(),
                user.tenantSlug(),
                user.tenantName(),
                user.planTier(),
                user.userId(),
                user.email(),
                user.role(),
                scopes,
                "sso_" + normalizedProvider,
                planRpm,
                null
        );
        auditLogService.record(
                user.tenantId(),
                user.userId(),
                "auth.oauth2_sso",
                "provider:" + normalizedProvider,
                Map.of("oauth_provider", normalizedProvider, "role", user.role(), "flow", authMethod)
        );
        return buildSessionResponse(
                issued,
                user.tenantId(),
                user.tenantSlug(),
                user.tenantName(),
                user.planTier(),
                user.userId(),
                user.email(),
                user.role(),
                scopes,
                planRpm,
                authMethod,
                null
        );
    }

    /**
     * Exchanges an active API key or signed demo persona for a short-lived JWT matching Phase 3.
     *
     * @param apiKey optional raw X-API-Key secret
     * @param email optional email for password login
     * @param password optional password
     * @param tenantSlug optional tenant slug
     * @param demoProfile optional dev demo profile name
     * @return signed session payload
     */
    public AuthSessionResponse issueSessionCompat(
            String apiKey,
            String email,
            String password,
            String tenantSlug,
            String demoProfile
    ) {
        if (apiKey != null && !apiKey.isBlank()) {
            GuardUrlPrincipal principal = apiKeyAuthService.authenticateApiKey(apiKey);
            JwtService.IssuedToken issued = jwtService.issueToken(
                    principal.tenantId(),
                    principal.tenantSlug(),
                    principal.tenantName(),
                    principal.planTier(),
                    principal.userId(),
                    principal.actorId(),
                    principal.role(),
                    principal.scopes(),
                    principal.keyPrefix(),
                    principal.rateLimitRpm(),
                    null
            );
            auditLogService.record(
                    principal.tenantId(),
                    principal.userId(),
                    "auth.api_key_exchange",
                    "key:" + principal.keyPrefix(),
                    Map.of("role", principal.role())
            );
            return buildSessionResponse(
                    issued,
                    principal.tenantId(),
                    principal.tenantSlug(),
                    principal.tenantName(),
                    principal.planTier(),
                    principal.userId(),
                    principal.actorId(),
                    principal.role(),
                    principal.scopes(),
                    principal.rateLimitRpm(),
                    "api_key",
                    null
            );
        }
        if (email != null && !email.isBlank() && password != null && !password.isBlank()) {
            return loginWithPassword(email, password, tenantSlug);
        }
        if (demoProfile != null && !demoProfile.isBlank()) {
            return loginDemoProfile(demoProfile);
        }
        throw new ApiException(
                HttpStatus.BAD_REQUEST,
                "Provide api_key, email + password, or an authorized demo_profile"
        );
    }

    /**
     * Issues a local dev demo persona session strictly when {@code guardurl.allow-demo-auth=true}.
     *
     * @param profileName persona key (soc_analyst, soc_admin, tenant_b_viewer)
     * @return signed demo session payload
     */
    public AuthSessionResponse loginDemoProfile(String profileName) {
        if (!properties.isAllowDemoAuth()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Demo authentication is disabled in this environment");
        }
        DemoProfileSpec profile = DEMO_PROFILES.get(profileName);
        if (profile == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Unknown demo profile: " + profileName);
        }
        UUID actorUuid = GuardUrlPrincipal.deterministicActorUuid(profile.actorId());
        Set<String> scopes = RolePolicy.defaultScopes(profile.role());
        JwtService.IssuedToken issued = jwtService.issueToken(
                profile.tenantId(),
                profile.tenantSlug(),
                profile.tenantName(),
                profile.planTier(),
                actorUuid,
                profile.actorId(),
                profile.role(),
                scopes,
                profile.keyPrefix(),
                profile.rateLimitRpm(),
                null
        );
        return buildSessionResponse(
                issued,
                profile.tenantId(),
                profile.tenantSlug(),
                profile.tenantName(),
                profile.planTier(),
                actorUuid,
                profile.actorId(),
                profile.role(),
                scopes,
                profile.rateLimitRpm(),
                "demo",
                null
        );
    }

    private UserRow authenticateUser(String cleanEmail, String rawPassword, String tenantSlug) {
        try {
            UserRow user = findUserByEmail(cleanEmail, tenantSlug);
            if (user == null || !apiKeyAuthService.verifyPassword(rawPassword, user.passwordHash())) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid email or password credentials");
            }
            return user;
        } catch (ApiException ex) {
            if (ex.getStatus() == HttpStatus.SERVICE_UNAVAILABLE
                    && localStore != null && localStore.isFallbackPermitted()) {
                var auth = localStore.authenticatePassword(cleanEmail, rawPassword, tenantSlug);
                return toUserRow(auth.user(), auth.tenant());
            }
            throw ex;
        }
    }

    private UserRow findUserByEmail(String cleanEmail, String tenantSlug) {
        try {
            ensureSchemaReady();
            List<UserRow> rows = db.asPlatform(jdbc -> {
                if (tenantSlug != null && !tenantSlug.isBlank()) {
                    return jdbc.query(
                            "SELECT u.id, u.tenant_id, t.slug, t.name, t.plan_tier, t.is_active, "
                                    + "u.email, u.password_hash, u.oauth_provider, u.role "
                                    + "FROM users u JOIN tenants t ON t.id = u.tenant_id "
                                    + "WHERE LOWER(u.email) = ? AND LOWER(t.slug) = ? LIMIT 1",
                            (rs, idx) -> mapUserRow(rs),
                            cleanEmail,
                            tenantSlug.trim().toLowerCase(Locale.ROOT)
                    );
                }
                return jdbc.query(
                        "SELECT u.id, u.tenant_id, t.slug, t.name, t.plan_tier, t.is_active, "
                                + "u.email, u.password_hash, u.oauth_provider, u.role "
                                + "FROM users u JOIN tenants t ON t.id = u.tenant_id "
                                + "WHERE LOWER(u.email) = ? ORDER BY t.created_at ASC LIMIT 1",
                        (rs, idx) -> mapUserRow(rs),
                        cleanEmail
                );
            });
            return rows.isEmpty() ? null : rows.get(0);
        } catch (DataAccessException | TransactionException ex) {
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable for user authentication"
            );
        }
    }

    private UserRow resolveOrProvisionOAuthUser(String provider, String cleanEmail, String tenantSlug) {
        try {
            ensureSchemaReady();
            UserRow existing = findUserByEmail(cleanEmail, tenantSlug);
            if (existing != null) {
                return existing;
            }
            String resolvedSlug = (tenantSlug != null && !tenantSlug.isBlank())
                    ? buildSlug(tenantSlug)
                    : "demo-soc";
            return db.asPlatform(jdbc -> {
                List<TenantMeta> tenants = jdbc.query(
                        "SELECT id, slug, name, plan_tier, is_active FROM tenants WHERE LOWER(slug) = ? LIMIT 1",
                        (rs, idx) -> new TenantMeta(
                                UUID.fromString(rs.getString("id")),
                                rs.getString("slug"),
                                rs.getString("name"),
                                rs.getString("plan_tier"),
                                rs.getBoolean("is_active")
                        ),
                        resolvedSlug
                );
                if (tenants.isEmpty()) {
                    throw new ApiException(
                            HttpStatus.NOT_FOUND,
                            "Target organization workspace not found for OAuth2 SSO: " + resolvedSlug
                    );
                }
                TenantMeta tenant = tenants.get(0);
                UUID newUserId = UUID.randomUUID();
                jdbc.update(
                        "INSERT INTO users (id, tenant_id, email, oauth_provider, role) "
                                + "VALUES (?, ?, ?, ?, ?)",
                        newUserId,
                        tenant.id(),
                        cleanEmail,
                        provider,
                        RolePolicy.ROLE_ANALYST
                );
                return new UserRow(
                        newUserId,
                        tenant.id(),
                        tenant.slug(),
                        tenant.name(),
                        tenant.planTier(),
                        tenant.active(),
                        cleanEmail,
                        null,
                        provider,
                        RolePolicy.ROLE_ANALYST
                );
            });
        } catch (ApiException ex) {
            if (ex.getStatus() == HttpStatus.SERVICE_UNAVAILABLE
                    && localStore != null && localStore.isFallbackPermitted()) {
                var auth = localStore.resolveOrProvisionOAuth(provider, cleanEmail, tenantSlug);
                return toUserRow(auth.user(), auth.tenant());
            }
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                var auth = localStore.resolveOrProvisionOAuth(provider, cleanEmail, tenantSlug);
                return toUserRow(auth.user(), auth.tenant());
            }
            throw new ApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PostgreSQL database unavailable for OAuth2 federation"
            );
        }
    }

    private UserRow toUserRow(LocalWorkspaceStore.UserRecord user, LocalWorkspaceStore.TenantRecord tenant) {
        return new UserRow(
                user.id(),
                tenant.id(),
                tenant.slug(),
                tenant.name(),
                tenant.planTier(),
                tenant.isActive(),
                user.email(),
                user.passwordHash(),
                user.oauthProvider(),
                user.role()
        );
    }

    private UserRow mapUserRow(ResultSet rs) throws SQLException {
        return new UserRow(
                UUID.fromString(rs.getString("id")),
                UUID.fromString(rs.getString("tenant_id")),
                rs.getString("slug"),
                rs.getString("name"),
                rs.getString("plan_tier"),
                rs.getBoolean("is_active"),
                rs.getString("email"),
                rs.getString("password_hash"),
                rs.getString("oauth_provider"),
                rs.getString("role")
        );
    }

    private AuthSessionResponse buildSessionResponse(
            JwtService.IssuedToken issued,
            UUID tenantId,
            String tenantSlug,
            String tenantName,
            String planTier,
            UUID userId,
            String actorId,
            String role,
            Set<String> scopes,
            int rateLimitRpm,
            String authMethod,
            String initialApiKeyOrNull
    ) {
        AuthPrincipalPayload principalPayload = new AuthPrincipalPayload(
                tenantId.toString(),
                tenantSlug,
                tenantName,
                planTier,
                userId.toString(),
                actorId,
                role,
                RolePolicy.toSortedList(scopes),
                rateLimitRpm
        );
        return new AuthSessionResponse(
                issued.accessToken(),
                "Bearer",
                issued.expiresAt(),
                authMethod,
                initialApiKeyOrNull,
                principalPayload
        );
    }

    private String buildSlug(String rawInput) {
        String cleaned = rawInput.trim().toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-+|-+$", "");
        if (cleaned.length() < 2) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Organization slug must contain alphanumeric characters");
        }
        return cleaned.length() > 48 ? cleaned.substring(0, 48) : cleaned;
    }

    private String normalizePlan(String plan) {
        if (plan == null || plan.isBlank()) {
            return "pro";
        }
        String lower = plan.trim().toLowerCase(Locale.ROOT);
        if (!ALLOWED_PLANS.contains(lower)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid plan_tier; allowed: free, pro, enterprise");
        }
        return lower;
    }

    private int resolvePlanRpm(String planTier) {
        return LocalWorkspaceStore.defaultPlanRateLimit(planTier);
    }

    private String normalizeOauthProvider(String provider) {
        String normalized = provider == null ? "" : provider.trim().toLowerCase(Locale.ROOT);
        if (!ALLOWED_OAUTH_PROVIDERS.contains(normalized)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "Unsupported OAuth2 provider. Allowed providers: google, github, okta"
            );
        }
        return normalized;
    }

    private String stripTrailingSlash(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "http://127.0.0.1:3000/gateway";
        }
        String trimmed = rawUrl.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }

    private Map<String, Object> providerMeta(
            String id,
            boolean configured,
            String redirectUri,
            List<String> envKeys
    ) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("id", id);
        meta.put("configured", configured);
        meta.put("mode", configured ? "oauth2_oidc" : (properties.isAllowDemoAuth() ? "dev_sandbox" : "disabled"));
        meta.put("authorize_url", "/gateway/api/v1/auth/oauth2/authorize/" + id);
        meta.put("redirect_uri", redirectUri);
        meta.put("env_keys", envKeys);
        return meta;
    }

    private AuthSessionResponse createOrganizationViaOAuth(
            String provider,
            String cleanEmail,
            String requestedOrgName,
            String requestedSlug,
            String requestedPlan,
            String authMethod
    ) {
        String derivedOrg = (requestedOrgName != null && !requestedOrgName.isBlank())
                ? requestedOrgName.trim()
                : deriveWorkspaceNameFromEmail(cleanEmail);
        String slugBase = (requestedSlug != null && !requestedSlug.isBlank()) ? requestedSlug : derivedOrg;
        String normalizedSlug = buildSlug(slugBase);
        String planTier = normalizePlan(requestedPlan);
        int rateLimitRpm = resolvePlanRpm(planTier);

        ApiKeyAuthService.GeneratedApiKey generatedKey = apiKeyAuthService.generateApiKey();
        UUID initialTenantId = UUID.randomUUID();
        UUID initialUserId = UUID.randomUUID();
        UUID keyId = UUID.randomUUID();
        Set<String> adminScopes = RolePolicy.defaultScopes(RolePolicy.ROLE_ADMIN);

        UUID effectiveTenantId = initialTenantId;
        UUID effectiveUserId = initialUserId;
        String rawKeyToReturn = generatedKey.rawKey();
        String keyPrefixToIssue = generatedKey.keyPrefix();

        try {
            ensureSchemaReady();
            db.asPlatform(jdbc -> {
                Integer slugMatches = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tenants WHERE slug = ?",
                        Integer.class,
                        normalizedSlug
                );
                if (slugMatches != null && slugMatches > 0) {
                    throw new ApiException(
                            HttpStatus.CONFLICT,
                            "Organization slug already exists: " + normalizedSlug
                    );
                }
                jdbc.update(
                        "INSERT INTO tenants (id, name, slug, plan_tier, is_active) VALUES (?, ?, ?, ?, TRUE)",
                        initialTenantId,
                        derivedOrg,
                        normalizedSlug,
                        planTier
                );
                jdbc.update(
                        "INSERT INTO users (id, tenant_id, email, oauth_provider, role) VALUES (?, ?, ?, ?, ?)",
                        initialUserId,
                        initialTenantId,
                        cleanEmail,
                        provider,
                        RolePolicy.ROLE_ADMIN
                );
                jdbc.update(
                        "INSERT INTO api_keys (id, tenant_id, key_prefix, key_hash, scopes, rate_limit_rpm) "
                                + "VALUES (?, ?, ?, ?, ?, ?)",
                        keyId,
                        initialTenantId,
                        generatedKey.keyPrefix(),
                        generatedKey.keyHash(),
                        adminScopes.toArray(new String[0]),
                        rateLimitRpm
                );
                return null;
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (DataAccessException | TransactionException ex) {
            if (localStore != null && localStore.isFallbackPermitted()) {
                var localOrg = localStore.registerOAuthOrganization(
                        derivedOrg,
                        normalizedSlug,
                        planTier,
                        cleanEmail,
                        provider,
                        rateLimitRpm
                );
                effectiveTenantId = localOrg.tenant().id();
                effectiveUserId = localOrg.admin().id();
                rawKeyToReturn = localOrg.rawApiKey();
                keyPrefixToIssue = localOrg.keyPrefix();
            } else {
                throw new ApiException(
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "PostgreSQL database unavailable while provisioning OAuth workspace"
                );
            }
        }

        JwtService.IssuedToken issued = jwtService.issueToken(
                effectiveTenantId,
                normalizedSlug,
                derivedOrg,
                planTier,
                effectiveUserId,
                cleanEmail,
                RolePolicy.ROLE_ADMIN,
                adminScopes,
                keyPrefixToIssue,
                rateLimitRpm,
                null
        );
        auditLogService.record(
                effectiveTenantId,
                effectiveUserId,
                "tenant.registered",
                "tenant:" + normalizedSlug,
                Map.of("plan_tier", planTier, "oauth_provider", provider, "initial_key_prefix", keyPrefixToIssue)
        );
        return buildSessionResponse(
                issued,
                effectiveTenantId,
                normalizedSlug,
                derivedOrg,
                planTier,
                effectiveUserId,
                cleanEmail,
                RolePolicy.ROLE_ADMIN,
                adminScopes,
                rateLimitRpm,
                authMethod,
                rawKeyToReturn
        );
    }

    private String deriveWorkspaceNameFromEmail(String email) {
        int atIdx = email.indexOf('@');
        String local = atIdx > 0 ? email.substring(0, atIdx) : "workspace";
        return local.replaceAll("[^a-zA-Z0-9]+", " ").trim() + " Security Workspace";
    }

    private List<Map<String, Object>> listDirectoryWorkspaces() {
        if (localStore != null && localStore.isFallbackPermitted()) {
            try {
                return listPostgresWorkspaces();
            } catch (DataAccessException | TransactionException ex) {
                return localStore.listTenants().stream()
                        .map(tenant -> {
                            List<Map<String, Object>> members = new ArrayList<>();
                            List<String> adminEmails = new ArrayList<>();
                            for (var u : localStore.listMembers(tenant.id())) {
                                Map<String, Object> m = new LinkedHashMap<>();
                                m.put("email", u.email());
                                m.put("role", u.role());
                                m.put("oauth_provider", u.oauthProvider());
                                members.add(m);
                                if (RolePolicy.ROLE_ADMIN.equals(u.role())) {
                                    adminEmails.add(u.email());
                                }
                            }
                            Map<String, Object> ws = new LinkedHashMap<>();
                            ws.put("slug", tenant.slug());
                            ws.put("name", tenant.name());
                            ws.put("plan_tier", tenant.planTier());
                            ws.put("admin_emails", adminEmails);
                            ws.put("members", members);
                            return ws;
                        })
                        .toList();
            }
        }
        return List.of();
    }

    private List<Map<String, Object>> listPostgresWorkspaces() {
        return db.asPlatform(jdbc -> {
            List<TenantMeta> tenants = jdbc.query(
                    "SELECT id, slug, name, plan_tier, is_active FROM tenants WHERE is_active = TRUE "
                            + "ORDER BY created_at ASC LIMIT 25",
                    (rs, idx) -> new TenantMeta(
                            UUID.fromString(rs.getString("id")),
                            rs.getString("slug"),
                            rs.getString("name"),
                            rs.getString("plan_tier"),
                            rs.getBoolean("is_active")
                    )
            );
            List<Map<String, Object>> result = new ArrayList<>();
            for (TenantMeta t : tenants) {
                List<Map<String, Object>> members = jdbc.query(
                        "SELECT email, oauth_provider, role FROM users WHERE tenant_id = ? ORDER BY email ASC",
                        (rs, idx) -> {
                            Map<String, Object> m = new LinkedHashMap<>();
                            m.put("email", rs.getString("email"));
                            m.put("role", rs.getString("role"));
                            m.put("oauth_provider", rs.getString("oauth_provider"));
                            return m;
                        },
                        t.id()
                );
                List<String> adminEmails = members.stream()
                        .filter(m -> RolePolicy.ROLE_ADMIN.equals(m.get("role")))
                        .map(m -> String.valueOf(m.get("email")))
                        .toList();
                Map<String, Object> ws = new LinkedHashMap<>();
                ws.put("slug", t.slug());
                ws.put("name", t.name());
                ws.put("plan_tier", t.planTier());
                ws.put("admin_emails", adminEmails);
                ws.put("members", members);
                result.add(ws);
            }
            return result;
        });
    }

    private record UserRow(
            UUID userId,
            UUID tenantId,
            String tenantSlug,
            String tenantName,
            String planTier,
            boolean tenantActive,
            String email,
            String passwordHash,
            String oauthProvider,
            String role
    ) {
    }

    private record TenantMeta(
            UUID id,
            String slug,
            String name,
            String planTier,
            boolean active
    ) {
    }

    private record DemoProfileSpec(
            UUID tenantId,
            String tenantSlug,
            String tenantName,
            String planTier,
            String actorId,
            String role,
            String keyPrefix,
            int rateLimitRpm
    ) {
    }

    /**
     * Nested verified principal payload aligned across Python fast-path and Java control-plane.
     *
     * @param tenantId verified tenant UUID
     * @param tenantSlug verified organization slug
     * @param tenantName human-readable organization name
     * @param planTier subscription tier
     * @param userId verified user UUID
     * @param actorId verified actor identifier
     * @param role verified RBAC role
     * @param scopes granted permission scopes
     * @param rateLimitRpm tenant/key RPM quota
     */
    public record AuthPrincipalPayload(
            String tenantId,
            String tenantSlug,
            String tenantName,
            String planTier,
            String userId,
            String actorId,
            String role,
            List<String> scopes,
            int rateLimitRpm
    ) {
    }

    /**
     * Unified authentication response returned on login, organization signup, SSO, and key exchange.
     *
     * @param accessToken signed Bearer JWT
     * @param tokenType token scheme ("Bearer")
     * @param expiresAtEpoch UNIX expiry seconds
     * @param authMethod authentication flow identifier
     * @param initialApiKey optional plaintext API key emitted ONCE on organization registration
     * @param principal nested verified principal context
     */
    public record AuthSessionResponse(
            String accessToken,
            String tokenType,
            long expiresAtEpoch,
            String authMethod,
            String initialApiKey,
            AuthPrincipalPayload principal
    ) {
    }
}
