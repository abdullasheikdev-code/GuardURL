package com.guardurl.controlplane.security;

import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Service;

/**
 * Mints and validates GuardURL HS256 JWTs interoperable with Phase 3 inference-service,
 * with optional external OAuth2/OIDC JWK verification when configured.
 */
@Service
public class JwtService {

    private final ControlPlaneProperties properties;
    private final SecretKey signingKey;
    private final JwtDecoder externalJwtDecoder;

    /**
     * Initializes JWT signing key and optional OIDC JWK Set decoder.
     *
     * @param properties control-plane properties
     */
    public JwtService(ControlPlaneProperties properties) {
        this.properties = properties;
        this.signingKey = buildSigningKey(properties.getJwtSecret());
        String jwkUri = properties.getOauth2JwkSetUri();
        if (jwkUri != null && !jwkUri.isBlank()) {
            this.externalJwtDecoder = NimbusJwtDecoder.withJwkSetUri(jwkUri.trim()).build();
        } else {
            this.externalJwtDecoder = null;
        }
    }

    private SecretKey buildSigningKey(String rawSecret) {
        byte[] rawBytes = rawSecret.getBytes(StandardCharsets.UTF_8);
        if (rawBytes.length >= 32) {
            return Keys.hmacShaKeyFor(rawBytes);
        }
        try {
            byte[] hashed = MessageDigest.getInstance("SHA-256").digest(rawBytes);
            return Keys.hmacShaKeyFor(hashed);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable for JWT key derivation", ex);
        }
    }

    /**
     * Mints an HS256 JWT bearing verified tenant, user, RBAC, and quota claims.
     *
     * @param tenantId verified tenant UUID
     * @param tenantSlug verified tenant slug
     * @param tenantName human-readable organization name
     * @param planTier subscription tier
     * @param userId verified user UUID
     * @param actorId human-readable actor identifier
     * @param role RBAC role
     * @param scopes granted permission scopes
     * @param keyPrefix rate-limit identifier prefix
     * @param rateLimitRpm effective per-minute rate limit
     * @param ttlSecondsOverride optional TTL override in seconds
     * @return minted token and UNIX expiry timestamp
     */
    public IssuedToken issueToken(
            UUID tenantId,
            String tenantSlug,
            String tenantName,
            String planTier,
            UUID userId,
            String actorId,
            String role,
            Set<String> scopes,
            String keyPrefix,
            int rateLimitRpm,
            Long ttlSecondsOverride
    ) {
        long ttl = ttlSecondsOverride != null && ttlSecondsOverride > 0
                ? ttlSecondsOverride
                : properties.getJwtTtlSeconds();
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(ttl);
        Set<String> resolvedScopes = (scopes == null || scopes.isEmpty())
                ? RolePolicy.defaultScopes(role)
                : scopes;

        String token = Jwts.builder()
                .issuer(properties.getJwtIssuer())
                .subject(actorId)
                .audience().add(properties.getJwtAudience()).and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .id(UUID.randomUUID().toString().replace("-", ""))
                .claim("tenant_id", tenantId.toString())
                .claim("tenant_slug", tenantSlug)
                .claim("tenant_name", tenantName)
                .claim("plan_tier", planTier)
                .claim("user_id", userId.toString())
                .claim("role", role)
                .claim("scopes", RolePolicy.toSortedList(resolvedScopes))
                .claim("key_prefix", keyPrefix)
                .claim("rate_limit_rpm", rateLimitRpm)
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();

        return new IssuedToken(token, expiresAt.getEpochSecond(), now.getEpochSecond());
    }

    /**
     * Verifies an HS256 JWT or configured OIDC RS256 Bearer token and extracts the security principal.
     *
     * @param rawToken raw Bearer token without "Bearer " prefix
     * @return verified principal
     */
    public GuardUrlPrincipal verifyBearerToken(String rawToken) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(properties.getJwtIssuer())
                    .requireAudience(properties.getJwtAudience())
                    .build()
                    .parseSignedClaims(rawToken)
                    .getPayload();
            return principalFromLocalClaims(claims, rawToken);
        } catch (JwtException | IllegalArgumentException localEx) {
            if (externalJwtDecoder != null) {
                return verifyExternalOidcToken(rawToken);
            }
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid or expired Bearer token");
        }
    }

    private GuardUrlPrincipal principalFromLocalClaims(Claims claims, String rawToken) {
        String sub = claims.getSubject();
        String tenantStr = claims.get("tenant_id", String.class);
        String roleRaw = claims.get("role", String.class);
        if (sub == null || sub.isBlank() || tenantStr == null || tenantStr.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Bearer token missing required subject or tenant claims");
        }
        String role = RolePolicy.normalizeRole(roleRaw);
        if (role == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Token contains unsupported RBAC role");
        }
        UUID tenantId = UUID.fromString(tenantStr);
        String userIdClaim = claims.get("user_id", String.class);
        UUID userId = parseUuidOrFallback(userIdClaim, sub);
        String tenantSlug = stringOrDefault(
                claims.get("tenant_slug", String.class),
                tenantId.toString().substring(0, 8)
        );
        String tenantName = stringOrDefault(claims.get("tenant_name", String.class), tenantSlug);
        String planTier = stringOrDefault(claims.get("plan_tier", String.class), "pro");
        String keyPrefix = stringOrDefault(claims.get("key_prefix", String.class), "jwt_session");
        Integer rpmClaim = claims.get("rate_limit_rpm", Integer.class);
        int rateLimitRpm = rpmClaim != null && rpmClaim > 0 ? rpmClaim : properties.getDefaultRateLimitRpm();
        Set<String> scopes = extractScopes(claims.get("scopes"), role);

        return new GuardUrlPrincipal(
                tenantId,
                tenantSlug,
                tenantName,
                planTier,
                userId,
                sub,
                role,
                scopes,
                keyPrefix,
                rateLimitRpm,
                "jwt",
                rawToken
        );
    }

    private GuardUrlPrincipal verifyExternalOidcToken(String rawToken) {
        try {
            Jwt jwt = externalJwtDecoder.decode(rawToken);
            String sub = jwt.getSubject();
            String email = jwt.getClaimAsString("email");
            String actor = (email != null && !email.isBlank()) ? email : sub;
            String tenantStr = jwt.getClaimAsString("tenant_id");
            if (actor == null || tenantStr == null || tenantStr.isBlank()) {
                throw new ApiException(
                        HttpStatus.UNAUTHORIZED,
                        "OIDC token is missing email/subject or tenant_id claim"
                );
            }
            String role = RolePolicy.normalizeRole(jwt.getClaimAsString("role"));
            if (role == null) {
                role = RolePolicy.ROLE_VIEWER;
            }
            UUID tenantId = UUID.fromString(tenantStr);
            UUID userId = parseUuidOrFallback(jwt.getClaimAsString("user_id"), actor);
            String tenantSlug = stringOrDefault(
                    jwt.getClaimAsString("tenant_slug"),
                    tenantId.toString().substring(0, 8)
            );
            String tenantName = stringOrDefault(jwt.getClaimAsString("tenant_name"), tenantSlug);
            String planTier = stringOrDefault(jwt.getClaimAsString("plan_tier"), "enterprise");
            Set<String> scopes = extractScopes(jwt.getClaim("scopes"), role);

            return new GuardUrlPrincipal(
                    tenantId,
                    tenantSlug,
                    tenantName,
                    planTier,
                    userId,
                    actor,
                    role,
                    scopes,
                    "oidc_" + tenantSlug,
                    properties.getDefaultRateLimitRpm(),
                    "oauth2",
                    rawToken
            );
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid or untrusted OAuth2/OIDC token");
        }
    }

    /**
     * Decodes an external OIDC token strictly via configured JWK Set URI without wrapping claims.
     *
     * @param idToken external OIDC JWT string
     * @return decoded Spring OAuth2 JWT
     */
    public Jwt decodeExternalOidcToken(String idToken) {
        if (externalJwtDecoder == null) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "External OAuth2 JWK Set URI is not configured on this gateway"
            );
        }
        try {
            return externalJwtDecoder.decode(idToken);
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "External OAuth2 ID token signature verification failed");
        }
    }

    private UUID parseUuidOrFallback(String rawUuid, String actorFallback) {
        if (rawUuid != null && !rawUuid.isBlank()) {
            try {
                return UUID.fromString(rawUuid);
            } catch (IllegalArgumentException ignore) {
                return GuardUrlPrincipal.deterministicActorUuid(actorFallback);
            }
        }
        return GuardUrlPrincipal.deterministicActorUuid(actorFallback);
    }

    private Set<String> extractScopes(Object claimObj, String role) {
        if (claimObj instanceof Collection<?> rawList && !rawList.isEmpty()) {
            Set<String> result = new LinkedHashSet<>();
            for (Object item : rawList) {
                if (item != null && !item.toString().isBlank()) {
                    result.add(item.toString());
                }
            }
            if (!result.isEmpty()) {
                return Set.copyOf(result);
            }
        }
        return RolePolicy.defaultScopes(role);
    }

    private String stringOrDefault(String value, String fallback) {
        return (value != null && !value.isBlank()) ? value : fallback;
    }

    /**
     * Signed JWT payload and timestamps.
     *
     * @param accessToken signed HS256 token string
     * @param expiresAt UNIX expiry epoch seconds
     * @param issuedAt UNIX issuance epoch seconds
     */
    public record IssuedToken(String accessToken, long expiresAt, long issuedAt) {
    }
}
