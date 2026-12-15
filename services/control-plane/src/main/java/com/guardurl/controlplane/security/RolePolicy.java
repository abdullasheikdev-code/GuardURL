package com.guardurl.controlplane.security;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Canonical RBAC role and scope definitions shared across JWT minting and endpoint guards.
 */
public final class RolePolicy {

    public static final String ROLE_ADMIN = "ADMIN";
    public static final String ROLE_ANALYST = "ANALYST";
    public static final String ROLE_VIEWER = "VIEWER";

    private static final Map<String, Set<String>> DEFAULT_SCOPES = Map.of(
            ROLE_ADMIN, Set.of(
                    "scan:read",
                    "scan:write",
                    "policy:read",
                    "policy:write",
                    "admin:model",
                    "admin:bloom",
                    "feedback:write",
                    "tenant:admin"
            ),
            ROLE_ANALYST, Set.of(
                    "scan:read",
                    "scan:write",
                    "policy:read",
                    "policy:write",
                    "feedback:write"
            ),
            ROLE_VIEWER, Set.of(
                    "scan:read",
                    "policy:read"
            )
    );

    private RolePolicy() {
    }

    /**
     * Validates and normalizes an RBAC role string.
     *
     * @param rawRole candidate role string
     * @return canonical uppercase role or null when unsupported
     */
    public static String normalizeRole(String rawRole) {
        if (rawRole == null) {
            return null;
        }
        String candidate = rawRole.trim().toUpperCase();
        if (DEFAULT_SCOPES.containsKey(candidate)) {
            return candidate;
        }
        return null;
    }

    /**
     * Returns default permission scopes for a verified role.
     *
     * @param role verified role name
     * @return immutable scope set
     */
    public static Set<String> defaultScopes(String role) {
        String normalized = normalizeRole(role);
        if (normalized == null) {
            return Set.of();
        }
        return DEFAULT_SCOPES.getOrDefault(normalized, Set.of());
    }

    /**
     * Converts scopes into a deterministic list for JWT claims.
     *
     * @param scopes set of permission scopes
     * @return sorted scope list
     */
    public static List<String> toSortedList(Set<String> scopes) {
        return scopes.stream().sorted().toList();
    }
}
