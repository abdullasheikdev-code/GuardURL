package com.guardurl.controlplane.web;

import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.RolePolicy;
import com.guardurl.controlplane.security.ZeroTrustAuthFilter;
import com.guardurl.controlplane.service.AuthGatewayService;
import com.guardurl.controlplane.service.OAuth2ProviderService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Identity, organization onboarding, OAuth2/OIDC exchange, and zero-trust session introspection
 * endpoints under {@code /api/v1/auth}.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthGatewayService authGatewayService;
    private final OAuth2ProviderService oAuth2ProviderService;

    /**
     * Constructs authentication controller.
     *
     * @param authGatewayService auth gateway service
     * @param oAuth2ProviderService real OAuth2/OIDC provider service
     */
    @Autowired
    public AuthController(
            AuthGatewayService authGatewayService,
            OAuth2ProviderService oAuth2ProviderService
    ) {
        this.authGatewayService = authGatewayService;
        this.oAuth2ProviderService = oAuth2ProviderService;
    }

    /**
     * Returns configured OAuth2/OIDC provider capabilities and (in dev mode) workspace directory.
     *
     * @return provider configuration summary
     */
    @GetMapping("/providers")
    public ResponseEntity<Map<String, Object>> providers() {
        return ResponseEntity.ok(authGatewayService.getAuthProvidersSummary());
    }

    /**
     * Authenticates a PostgreSQL user via Argon2id password check and issues a JWT.
     *
     * @param request login request
     * @return signed JWT session payload
     */
    @PostMapping("/login")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> login(
            @Valid @RequestBody LoginRequest request
    ) {
        return ResponseEntity.ok(
                authGatewayService.loginWithPassword(request.email(), request.password(), request.tenantSlug())
        );
    }

    /**
     * Provisions a new organization tenant, ADMIN user, and initial SHA-256 hashed API key.
     *
     * @param request signup payload
     * @return signed JWT session plus initial API key shown once
     */
    @PostMapping("/register")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> register(
            @Valid @RequestBody RegisterOrgRequest request
    ) {
        AuthGatewayService.AuthSessionResponse created = authGatewayService.registerOrganization(
                request.organizationName(),
                request.organizationSlug(),
                request.planTier(),
                request.adminEmail(),
                request.password()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    /**
     * Exchanges an external verified OIDC ID token (or dev SSO bridge assertion) for a GuardURL JWT.
     *
     * @param request OAuth2 exchange request
     * @return signed JWT session payload
     */
    @PostMapping("/oauth2/exchange")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> oauth2Exchange(
            @Valid @RequestBody OAuth2ExchangeRequest request
    ) {
        return ResponseEntity.ok(
                authGatewayService.oauth2SsoExchange(
                        request.provider(),
                        request.email(),
                        request.tenantSlug(),
                        request.idToken(),
                        request.workspaceMode(),
                        request.organizationName(),
                        request.planTier()
                )
        );
    }

    /**
     * Starts an external OAuth2 Authorization Code + PKCE flow with Google, GitHub, or Okta.
     *
     * @param provider provider identifier
     * @param workspaceMode "join" or "create"
     * @param tenantSlug target workspace slug
     * @param organizationName new workspace name when creating
     * @param planTier subscription tier when creating
     * @return 302 redirect to the configured identity provider
     */
    @GetMapping("/oauth2/authorize/{provider}")
    public ResponseEntity<Void> oauth2Authorize(
            @PathVariable("provider") String provider,
            @RequestParam(name = "workspace_mode", required = false) String workspaceMode,
            @RequestParam(name = "tenant_slug", required = false) String tenantSlug,
            @RequestParam(name = "organization_name", required = false) String organizationName,
            @RequestParam(name = "plan_tier", required = false) String planTier
    ) {
        URI target = oAuth2ProviderService.buildAuthorizationRedirect(
                provider,
                workspaceMode,
                tenantSlug,
                organizationName,
                planTier
        );
        return ResponseEntity.status(HttpStatus.FOUND).location(target).build();
    }

    /**
     * Handles the OAuth2 provider redirect callback, verifies cryptographic tokens/emails, and
     * redirects to the frontend with a single-use opaque {@code sso_code}.
     *
     * @param provider provider identifier
     * @param code authorization code
     * @param state CSRF state token
     * @param error optional error returned by provider
     * @return 302 redirect back to dashboard
     */
    @GetMapping("/oauth2/callback/{provider}")
    public ResponseEntity<Void> oauth2Callback(
            @PathVariable("provider") String provider,
            @RequestParam(name = "code", required = false) String code,
            @RequestParam(name = "state", required = false) String state,
            @RequestParam(name = "error", required = false) String error
    ) {
        URI target = oAuth2ProviderService.handleCallback(provider, code, state, error);
        return ResponseEntity.status(HttpStatus.FOUND).location(target).build();
    }

    /**
     * Exchanges a single-use {@code sso_code} returned via OAuth2 redirect for the GuardURL session.
     *
     * @param request completion code payload
     * @return signed GuardURL JWT session payload
     */
    @PostMapping("/oauth2/complete")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> oauth2Complete(
            @Valid @RequestBody CompleteSsoRequest request
    ) {
        return ResponseEntity.ok(oAuth2ProviderService.completeSsoCode(request.code()));
    }

    /**
     * Issues a local dev demo persona session when allowed by configuration.
     *
     * @param request demo profile name
     * @return signed demo JWT payload
     */
    @PostMapping("/demo")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> demoLogin(
            @Valid @RequestBody DemoLoginRequest request
    ) {
        return ResponseEntity.ok(authGatewayService.loginDemoProfile(request.profile()));
    }

    /**
     * Phase-3-compatible session endpoint accepting API key, password login, or demo profile.
     *
     * @param request session exchange payload
     * @return signed JWT session payload
     */
    @PostMapping("/session")
    public ResponseEntity<AuthGatewayService.AuthSessionResponse> session(
            @Valid @RequestBody SessionCompatRequest request
    ) {
        return ResponseEntity.ok(
                authGatewayService.issueSessionCompat(
                        request.apiKey(),
                        request.email(),
                        request.password(),
                        request.tenantSlug(),
                        request.demoProfile()
                )
        );
    }

    /**
     * Returns verified identity, tenant workspace, and RBAC scope metadata from the current session.
     *
     * @param request HTTP servlet request populated by ZeroTrustAuthFilter
     * @return principal metadata map
     */
    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> me(HttpServletRequest request) {
        GuardUrlPrincipal principal = (GuardUrlPrincipal) request.getAttribute(
                ZeroTrustAuthFilter.REQUEST_PRINCIPAL_ATTR
        );
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tenant_id", principal.tenantId().toString());
        body.put("tenant_slug", principal.tenantSlug());
        body.put("tenant_name", principal.tenantName());
        body.put("plan_tier", principal.planTier());
        body.put("user_id", principal.userId().toString());
        body.put("actor_id", principal.actorId());
        body.put("role", principal.role());
        body.put("scopes", RolePolicy.toSortedList(principal.scopes()));
        body.put("key_prefix", principal.keyPrefix());
        body.put("rate_limit_rpm", principal.rateLimitRpm());
        body.put("auth_method", principal.authMethod());
        return ResponseEntity.ok(body);
    }

    /**
     * Strict password login request DTO (rejects extra fields such as {@code tenant_id}).
     *
     * @param email verified account email
     * @param password user password
     * @param tenantSlug optional workspace slug
     */
    public record LoginRequest(
            @NotBlank @Email String email,
            @NotBlank @Size(min = 1, max = 256) String password,
            @Size(max = 64) String tenantSlug
    ) {
    }

    /**
     * Strict organization self-registration request DTO.
     *
     * @param organizationName display name
     * @param organizationSlug optional custom URL slug
     * @param planTier tier (free, pro, enterprise)
     * @param adminEmail initial administrator email
     * @param password administrator password
     */
    public record RegisterOrgRequest(
            @NotBlank @Size(min = 2, max = 120) String organizationName,
            @Size(max = 64) String organizationSlug,
            @Size(max = 32) String planTier,
            @NotBlank @Email String adminEmail,
            @NotBlank @Size(min = 8, max = 256) String password
    ) {
    }

    /**
     * Strict OAuth2 SSO exchange request DTO.
     *
     * @param provider SSO provider (google, github, okta)
     * @param email email for dev federation bridge
     * @param tenantSlug optional workspace slug
     * @param idToken optional external OIDC JWT verified via JWK Set URI
     * @param workspaceMode optional "join" or "create" workspace onboarding mode
     * @param organizationName optional new organization display name
     * @param planTier optional subscription tier for new organization
     */
    public record OAuth2ExchangeRequest(
            @NotBlank String provider,
            @Email String email,
            @Size(max = 64) String tenantSlug,
            @Size(max = 4096) String idToken,
            @Size(max = 16) String workspaceMode,
            @Size(max = 120) String organizationName,
            @Size(max = 32) String planTier
    ) {
    }

    /**
     * Single-use OAuth2 callback code completion DTO.
     *
     * @param code opaque single-use SSO code
     */
    public record CompleteSsoRequest(@NotBlank @Size(max = 256) String code) {
    }

    /**
     * Strict dev demo login DTO.
     *
     * @param profile demo profile key
     */
    public record DemoLoginRequest(@NotBlank String profile) {
    }

    /**
     * Strict Phase-3-compatible session exchange DTO.
     *
     * @param apiKey optional raw API key
     * @param email optional user email
     * @param password optional user password
     * @param tenantSlug optional tenant slug
     * @param demoProfile optional dev demo profile
     */
    public record SessionCompatRequest(
            String apiKey,
            String email,
            String password,
            String tenantSlug,
            String demoProfile
    ) {
    }
}
