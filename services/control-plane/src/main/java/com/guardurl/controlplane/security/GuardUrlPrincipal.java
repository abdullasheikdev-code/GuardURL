package com.guardurl.controlplane.security;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;

/**
 * Verified tenant and RBAC security principal derived exclusively from signed credentials.
 *
 * @param tenantId verified tenant UUID
 * @param tenantSlug verified tenant slug
 * @param tenantName human-readable organization name
 * @param planTier subscription tier (free, pro, enterprise)
 * @param userId verified UUID identifying the actor for DB audit/feedback foreign keys
 * @param actorId human-readable actor identifier (typically verified email or key label)
 * @param role RBAC role (ADMIN, ANALYST, VIEWER)
 * @param scopes fine-grained granted permission scopes
 * @param keyPrefix non-secret identifier prefix for rate-limit keys and audit tracking
 * @param rateLimitRpm effective sliding-window limit per minute
 * @param authMethod credential verification path (jwt, api_key, oauth2, demo)
 * @param rawJwtOrNull optional verified JWT forwarded to downstream internal services
 */
public record GuardUrlPrincipal(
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
        String authMethod,
        String rawJwtOrNull
) {

    /**
     * Checks whether this principal holds the requested permission scope.
     *
     * @param scope required scope string
     * @return true if present
     */
    public boolean hasScope(String scope) {
        return scopes != null && scopes.contains(scope);
    }

    /**
     * Computes a deterministic UUID from a non-UUID actor identifier when needed by UUID columns.
     *
     * @param actorId actor label or email
     * @return valid UUID v3
     */
    public static UUID deterministicActorUuid(String actorId) {
        return UUID.nameUUIDFromBytes(("guardurl-actor:" + actorId).getBytes(StandardCharsets.UTF_8));
    }
}
