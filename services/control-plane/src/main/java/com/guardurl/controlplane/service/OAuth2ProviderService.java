package com.guardurl.controlplane.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Service;

/**
 * Handles live OAuth2 Authorization Code + PKCE flows with Google (native account picker),
 * GitHub, and Okta OIDC, including JWK signature verification and single-use SSO code exchange.
 */
@Service
public class OAuth2ProviderService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private static final Duration STATE_TTL = Duration.ofMinutes(5);
    private static final Duration CODE_TTL = Duration.ofSeconds(90);

    private final ControlPlaneProperties properties;
    private final AuthGatewayService authGatewayService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    private final Map<String, PendingAuthState> pendingStates = new ConcurrentHashMap<>();
    private final Map<String, CompletedSsoCode> completedCodes = new ConcurrentHashMap<>();

    /**
     * Constructs live OAuth2/OIDC provider orchestration service.
     *
     * @param properties control-plane configuration
     * @param authGatewayService session issuance gateway
     * @param objectMapper Jackson JSON mapper
     */
    public OAuth2ProviderService(
            ControlPlaneProperties properties,
            AuthGatewayService authGatewayService,
            ObjectMapper objectMapper
    ) {
        this.properties = properties;
        this.authGatewayService = authGatewayService;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    /**
     * Builds the external provider authorization redirect URI using cryptographic CSRF state
     * and S256 PKCE parameters.
     *
     * @param provider provider id (google, github, okta)
     * @param workspaceMode "join" or "create"
     * @param tenantSlug target workspace slug
     * @param organizationName optional new organization name
     * @param planTier optional subscription tier
     * @return provider authorization URI
     */
    public URI buildAuthorizationRedirect(
            String provider,
            String workspaceMode,
            String tenantSlug,
            String organizationName,
            String planTier
    ) {
        pruneExpired();
        String normProvider = normalizeProvider(provider);
        requireProviderConfigured(normProvider);

        String state = randomToken(32);
        String nonce = randomToken(24);
        String codeVerifier = randomToken(48);
        String codeChallenge = s256Challenge(codeVerifier);
        String redirectUri = callbackUri(normProvider);

        String cleanMode = (workspaceMode == null || workspaceMode.isBlank())
                ? "join"
                : workspaceMode.trim().toLowerCase(Locale.ROOT);
        pendingStates.put(state, new PendingAuthState(
                normProvider,
                cleanMode,
                tenantSlug,
                organizationName,
                planTier,
                codeVerifier,
                nonce,
                Instant.now().plus(STATE_TTL)
        ));

        return switch (normProvider) {
            case "google" -> URI.create("https://accounts.google.com/o/oauth2/v2/auth?"
                    + formEncode(Map.of(
                            "client_id", properties.getGoogleClientId().trim(),
                            "redirect_uri", redirectUri,
                            "response_type", "code",
                            "scope", "openid email profile",
                            "state", state,
                            "nonce", nonce,
                            "code_challenge", codeChallenge,
                            "code_challenge_method", "S256",
                            "prompt", "select_account"
                    )));
            case "github" -> URI.create("https://github.com/login/oauth/authorize?"
                    + formEncode(Map.of(
                            "client_id", properties.getGithubClientId().trim(),
                            "redirect_uri", redirectUri,
                            "scope", "read:user user:email",
                            "state", state
                    )));
            case "okta" -> URI.create(stripTrailingSlash(properties.getOktaIssuer()) + "/v1/authorize?"
                    + formEncode(Map.of(
                            "client_id", properties.getOktaClientId().trim(),
                            "redirect_uri", redirectUri,
                            "response_type", "code",
                            "scope", "openid email profile",
                            "state", state,
                            "nonce", nonce,
                            "code_challenge", codeChallenge,
                            "code_challenge_method", "S256",
                            "prompt", "login"
                    )));
            default -> throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported provider: " + normProvider);
        };
    }

    /**
     * Handles OAuth2 authorization code callback, validates CSRF state and provider ID tokens,
     * and returns the frontend completion URI bearing a single-use opaque {@code sso_code}.
     *
     * @param provider provider id
     * @param code authorization code from provider
     * @param state CSRF state token
     * @param error optional error code from provider
     * @return redirect target back to the dashboard
     */
    public URI handleCallback(String provider, String code, String state, String error) {
        pruneExpired();
        String webBase = stripTrailingSlash(properties.getPublicWebOrigin());
        if (error != null && !error.isBlank()) {
            return URI.create(webBase + "/?sso_error=" + urlEnc(error));
        }
        String normProvider = normalizeProvider(provider);
        PendingAuthState pending = state == null ? null : pendingStates.remove(state);
        if (pending == null || !pending.provider().equals(normProvider)
                || Instant.now().isAfter(pending.expiresAt())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid or expired OAuth2 state token");
        }
        if (code == null || code.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Missing authorization code from provider");
        }

        String verifiedEmail = switch (normProvider) {
            case "google" -> exchangeAndVerifyGoogle(code, pending);
            case "github" -> exchangeAndVerifyGithub(code, normProvider);
            case "okta" -> exchangeAndVerifyOkta(code, pending);
            default -> throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported provider: " + normProvider);
        };

        AuthGatewayService.AuthSessionResponse session = authGatewayService.issueOAuthSessionFromVerifiedProvider(
                normProvider,
                verifiedEmail,
                pending.tenantSlug(),
                pending.workspaceMode(),
                pending.organizationName(),
                pending.planTier(),
                "oauth2_oidc_" + normProvider
        );

        String exchangeCode = randomToken(32);
        completedCodes.put(exchangeCode, new CompletedSsoCode(session, Instant.now().plus(CODE_TTL)));
        return URI.create(webBase + "/?sso_code=" + urlEnc(exchangeCode));
    }

    /**
     * Exchanges a single-use opaque {@code sso_code} for the signed GuardURL session response.
     *
     * @param ssoCode single-use redirect exchange code
     * @return minted session payload
     */
    public AuthGatewayService.AuthSessionResponse completeSsoCode(String ssoCode) {
        pruneExpired();
        CompletedSsoCode item = ssoCode == null ? null : completedCodes.remove(ssoCode.trim());
        if (item == null || Instant.now().isAfter(item.expiresAt())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid or expired SSO completion code");
        }
        return item.session();
    }

    private String exchangeAndVerifyGoogle(String code, PendingAuthState pending) {
        Map<String, Object> tokenResp = postForm(
                "https://oauth2.googleapis.com/token",
                Map.of(
                        "code", code,
                        "client_id", properties.getGoogleClientId().trim(),
                        "client_secret", properties.getGoogleClientSecret().trim(),
                        "redirect_uri", callbackUri("google"),
                        "grant_type", "authorization_code",
                        "code_verifier", pending.codeVerifier()
                )
        );
        String idToken = stringClaim(tokenResp.get("id_token"));
        if (idToken == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Google token response omitted id_token");
        }
        Jwt jwt = NimbusJwtDecoder.withJwkSetUri("https://www.googleapis.com/oauth2/v3/certs").build().decode(idToken);
        List<String> aud = jwt.getAudience();
        if (aud == null || !aud.contains(properties.getGoogleClientId().trim())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Google ID token audience mismatch");
        }
        Boolean emailVerified = jwt.getClaimAsBoolean("email_verified");
        if (!Boolean.TRUE.equals(emailVerified)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Google account email is not verified");
        }
        String nonceClaim = jwt.getClaimAsString("nonce");
        if (!pending.nonce().equals(nonceClaim)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Google ID token nonce mismatch");
        }
        String email = jwt.getClaimAsString("email");
        if (email == null || email.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Google ID token missing verified email");
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private String exchangeAndVerifyOkta(String code, PendingAuthState pending) {
        String issuerBase = stripTrailingSlash(properties.getOktaIssuer());
        Map<String, Object> tokenResp = postForm(
                issuerBase + "/v1/token",
                Map.of(
                        "code", code,
                        "client_id", properties.getOktaClientId().trim(),
                        "client_secret", properties.getOktaClientSecret().trim(),
                        "redirect_uri", callbackUri("okta"),
                        "grant_type", "authorization_code",
                        "code_verifier", pending.codeVerifier()
                )
        );
        String idToken = stringClaim(tokenResp.get("id_token"));
        if (idToken == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Okta token response omitted id_token");
        }
        Jwt jwt = NimbusJwtDecoder.withJwkSetUri(issuerBase + "/v1/keys").build().decode(idToken);
        List<String> aud = jwt.getAudience();
        if (aud == null || !aud.contains(properties.getOktaClientId().trim())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Okta ID token audience mismatch");
        }
        String nonceClaim = jwt.getClaimAsString("nonce");
        if (!pending.nonce().equals(nonceClaim)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Okta ID token nonce mismatch");
        }
        String email = jwt.getClaimAsString("email");
        if (email == null || email.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Okta ID token missing email claim");
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private String exchangeAndVerifyGithub(String code, String normProvider) {
        Map<String, Object> tokenResp = postForm(
                "https://github.com/login/oauth/access_token",
                Map.of(
                        "code", code,
                        "client_id", properties.getGithubClientId().trim(),
                        "client_secret", properties.getGithubClientSecret().trim(),
                        "redirect_uri", callbackUri(normProvider)
                )
        );
        String accessToken = stringClaim(tokenResp.get("access_token"));
        if (accessToken == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "GitHub access_token exchange failed");
        }
        HttpRequest emailReq = HttpRequest.newBuilder(URI.create("https://api.github.com/user/emails"))
                .timeout(Duration.ofSeconds(10))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + accessToken)
                .header("User-Agent", "GuardURL-ControlPlane")
                .GET()
                .build();
        try {
            HttpResponse<String> resp = httpClient.send(emailReq, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Unable to read verified GitHub emails");
            }
            List<Map<String, Object>> emails = objectMapper.readValue(
                    resp.body(),
                    new TypeReference<>() { }
            );
            String best = null;
            for (Map<String, Object> item : emails) {
                boolean verified = Boolean.TRUE.equals(item.get("verified"));
                boolean primary = Boolean.TRUE.equals(item.get("primary"));
                String addr = stringClaim(item.get("email"));
                if (verified && addr != null) {
                    if (primary) {
                        return addr.trim().toLowerCase(Locale.ROOT);
                    }
                    if (best == null) {
                        best = addr.trim().toLowerCase(Locale.ROOT);
                    }
                }
            }
            if (best == null) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "GitHub account has no verified email address");
            }
            return best;
        } catch (ApiException ex) {
            throw ex;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new ApiException(HttpStatus.BAD_GATEWAY, "Failed verifying GitHub identity");
        }
    }

    private Map<String, Object> postForm(String url, Map<String, String> params) {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("Accept", "application/json")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(formEncode(params)))
                .build();
        try {
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new ApiException(
                        HttpStatus.UNAUTHORIZED,
                        "OAuth2 provider rejected authorization code exchange"
                );
            }
            return objectMapper.readValue(resp.body(), new TypeReference<>() { });
        } catch (ApiException ex) {
            throw ex;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new ApiException(HttpStatus.BAD_GATEWAY, "OAuth2 provider token endpoint unreachable");
        }
    }

    private void requireProviderConfigured(String normProvider) {
        if (!isProviderConfigured(normProvider, properties)) {
            throw new ApiException(
                    HttpStatus.NOT_IMPLEMENTED,
                    "Live OAuth2 credentials for '" + normProvider + "' are not configured or use placeholder text"
            );
        }
    }

    /**
     * Checks whether the requested OAuth2/OIDC provider has non-placeholder live credentials.
     *
     * @param normProvider normalized provider identifier (google, github, okta)
     * @param props control-plane properties
     * @return true when configured with plausible non-placeholder credentials
     */
    public static boolean isProviderConfigured(String normProvider, ControlPlaneProperties props) {
        if (props == null) {
            return false;
        }
        return switch (normProvider) {
            case "google" -> isRealCredential(props.getGoogleClientId())
                    && props.getGoogleClientId().trim().endsWith(".apps.googleusercontent.com")
                    && isRealCredential(props.getGoogleClientSecret());
            case "github" -> isRealCredential(props.getGithubClientId())
                    && isRealCredential(props.getGithubClientSecret());
            case "okta" -> isRealCredential(props.getOktaIssuer())
                    && isRealCredential(props.getOktaClientId())
                    && isRealCredential(props.getOktaClientSecret());
            default -> false;
        };
    }

    private static boolean isRealCredential(String value) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        return !lower.equals("none")
                && !lower.equals("null")
                && !lower.equals("disabled")
                && !lower.equals("n/a")
                && !lower.equals("na")
                && !lower.equals("skip")
                && !lower.equals("tbd")
                && !lower.startsWith("replace-with-")
                && !lower.startsWith("placeholder")
                && !lower.startsWith("your-")
                && !lower.startsWith("<");
    }

    private String callbackUri(String normProvider) {
        return stripTrailingSlash(properties.getPublicGatewayOrigin())
                + "/api/v1/auth/oauth2/callback/" + normProvider;
    }

    private String normalizeProvider(String provider) {
        String norm = provider == null ? "" : provider.trim().toLowerCase(Locale.ROOT);
        if (!norm.equals("google") && !norm.equals("github") && !norm.equals("okta")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Unsupported OAuth2 provider: " + provider);
        }
        return norm;
    }

    private void pruneExpired() {
        Instant now = Instant.now();
        pendingStates.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
        completedCodes.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
    }

    private static String randomToken(int byteCount) {
        byte[] bytes = new byte[byteCount];
        SECURE_RANDOM.nextBytes(bytes);
        return B64_URL.encodeToString(bytes);
    }

    private static String s256Challenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return B64_URL.encodeToString(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable for PKCE", ex);
        }
    }

    private static String formEncode(Map<String, String> params) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(urlEnc(entry.getKey())).append('=').append(urlEnc(entry.getValue()));
        }
        return sb.toString();
    }

    private static String urlEnc(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }

    private static String stripTrailingSlash(String url) {
        if (url == null || url.isBlank()) {
            return "";
        }
        String trimmed = url.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }

    private static String stringClaim(Object obj) {
        return obj == null ? null : obj.toString();
    }

    private record PendingAuthState(
            String provider,
            String workspaceMode,
            String tenantSlug,
            String organizationName,
            String planTier,
            String codeVerifier,
            String nonce,
            Instant expiresAt
    ) {
    }

    private record CompletedSsoCode(
            AuthGatewayService.AuthSessionResponse session,
            Instant expiresAt
    ) {
    }
}
