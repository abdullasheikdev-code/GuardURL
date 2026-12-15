package com.guardurl.controlplane.web;

import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.ZeroTrustAuthFilter;
import com.guardurl.controlplane.service.TenantManagementService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Multi-tenant workspace governance endpoints for managing organization metadata,
 * RBAC team members, and SHA-256 hashed API keys strictly scoped to the verified tenant.
 */
@RestController
@RequestMapping("/api/v1/tenants")
public class TenantController {

    private final TenantManagementService tenantManagementService;

    /**
     * Constructs tenant governance controller.
     *
     * @param tenantManagementService tenant CRUD and key lifecycle service
     */
    public TenantController(TenantManagementService tenantManagementService) {
        this.tenantManagementService = tenantManagementService;
    }

    /**
     * Returns verified workspace profile, team members, and issued API keys (no hashes/secrets).
     *
     * @param request servlet request
     * @return workspace summary
     */
    @GetMapping("/me")
    public ResponseEntity<TenantManagementService.TenantWorkspaceSummary> getWorkspace(
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(tenantManagementService.getWorkspaceSummary(principal(request)));
    }

    /**
     * Updates current workspace display name or plan tier (ADMIN only).
     *
     * @param request update payload
     * @param httpRequest servlet request
     * @return updated tenant profile
     */
    @PatchMapping("/me")
    public ResponseEntity<TenantManagementService.TenantProfile> updateWorkspace(
            @Valid @RequestBody UpdateTenantRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(
                tenantManagementService.updateCurrentTenant(
                        principal(httpRequest),
                        request.name(),
                        request.planTier()
                )
        );
    }

    /**
     * Provisions a new member inside the verified tenant workspace (ADMIN only).
     *
     * @param request member creation payload
     * @param httpRequest servlet request
     * @return created member metadata
     */
    @PostMapping("/users")
    public ResponseEntity<TenantManagementService.TenantMemberSummary> createMember(
            @Valid @RequestBody CreateMemberRequest request,
            HttpServletRequest httpRequest
    ) {
        TenantManagementService.TenantMemberSummary member = tenantManagementService.createMember(
                principal(httpRequest),
                request.email(),
                request.role(),
                request.password(),
                request.oauthProvider()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(member);
    }

    /**
     * Updates a team member's RBAC role inside the verified tenant workspace (ADMIN only).
     *
     * @param userId target team member UUID
     * @param request new role payload
     * @param httpRequest servlet request
     * @return updated member metadata
     */
    @PatchMapping("/users/{userId}/role")
    public ResponseEntity<TenantManagementService.TenantMemberSummary> updateMemberRole(
            @PathVariable("userId") UUID userId,
            @Valid @RequestBody UpdateMemberRoleRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(
                tenantManagementService.updateMemberRole(
                        principal(httpRequest),
                        userId,
                        request.role()
                )
        );
    }

    /**
     * Creates a new SHA-256 hashed API key under the caller's tenant and returns the plaintext
     * secret ONCE in the HTTP response (ADMIN only).
     *
     * @param request key creation specification
     * @param httpRequest servlet request
     * @return created API key response
     */
    @PostMapping("/api-keys")
    public ResponseEntity<TenantManagementService.CreatedApiKeyResponse> createApiKey(
            @Valid @RequestBody CreateApiKeyRequest request,
            HttpServletRequest httpRequest
    ) {
        TenantManagementService.CreatedApiKeyResponse created = tenantManagementService.createApiKey(
                principal(httpRequest),
                request.scopes(),
                request.rateLimitRpm(),
                request.ttlDays()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    /**
     * Revokes an API key belonging to the caller's tenant (ADMIN only).
     *
     * @param keyId target key UUID
     * @param httpRequest servlet request
     * @return confirmation payload
     */
    @DeleteMapping("/api-keys/{keyId}")
    public ResponseEntity<Map<String, Object>> revokeApiKey(
            @PathVariable("keyId") UUID keyId,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(tenantManagementService.revokeApiKey(principal(httpRequest), keyId));
    }

    private GuardUrlPrincipal principal(HttpServletRequest request) {
        return (GuardUrlPrincipal) request.getAttribute(ZeroTrustAuthFilter.REQUEST_PRINCIPAL_ATTR);
    }

    /**
     * Strict tenant update payload.
     *
     * @param name optional display name
     * @param planTier optional subscription tier
     */
    public record UpdateTenantRequest(
            @Size(min = 2, max = 120) String name,
            @Size(max = 32) String planTier
    ) {
    }

    /**
     * Strict team member onboarding DTO.
     *
     * @param email user email address
     * @param role RBAC role
     * @param password optional initial password
     * @param oauthProvider optional OAuth2 provider
     */
    public record CreateMemberRequest(
            @NotBlank @Email String email,
            @NotBlank String role,
            @Size(max = 256) String password,
            @Size(max = 64) String oauthProvider
    ) {
    }

    /**
     * Strict team member role update DTO.
     *
     * @param role target RBAC role (ADMIN, ANALYST, VIEWER)
     */
    public record UpdateMemberRoleRequest(@NotBlank String role) {
    }

    /**
     * Strict API key generation request DTO.
     *
     * @param scopes optional permission scopes
     * @param rateLimitRpm optional per-minute quota
     * @param ttlDays optional expiry horizon in days
     */
    public record CreateApiKeyRequest(
            List<String> scopes,
            @Min(1) @Max(10000) Integer rateLimitRpm,
            @Min(1) @Max(3650) Integer ttlDays
    ) {
    }
}
