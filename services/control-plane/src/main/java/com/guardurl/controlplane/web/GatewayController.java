package com.guardurl.controlplane.web;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.ZeroTrustAuthFilter;
import com.guardurl.controlplane.service.GatewayRoutingService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * RBAC-enforced API gateway routing URL checks, tenant policies, telemetry, and admin ops
 * to the Phase 3 {@code inference-service}.
 */
@RestController
@RequestMapping("/api/v1")
public class GatewayController {

    private final GatewayRoutingService gatewayRoutingService;

    /**
     * Constructs API gateway controller.
     *
     * @param gatewayRoutingService downstream router
     */
    public GatewayController(GatewayRoutingService gatewayRoutingService) {
        this.gatewayRoutingService = gatewayRoutingService;
    }

    /**
     * Evaluates a single URL through the Control Plane -> Fast Path pipeline.
     *
     * @param request scan check DTO (rejects any embedded {@code tenant_id})
     * @param httpRequest servlet request
     * @return proxied verdict JSON
     */
    @PostMapping("/scans/check")
    public ResponseEntity<String> checkUrl(
            @Valid @RequestBody ScanRequestDto request,
            HttpServletRequest httpRequest
    ) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "scan:write",
                "POST",
                "/v1/scan",
                request,
                traceId(httpRequest),
                null,
                true
        );
    }

    /**
     * Evaluates a batch of up to 128 URLs through the Control Plane -> Fast Path pipeline.
     *
     * @param request batch scan DTO
     * @param httpRequest servlet request
     * @return proxied batch verdict JSON
     */
    @PostMapping("/scans/batch")
    public ResponseEntity<String> checkBatch(
            @Valid @RequestBody BatchScanRequestDto request,
            HttpServletRequest httpRequest
    ) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "scan:write",
                "POST",
                "/v1/scan/batch",
                request,
                traceId(httpRequest),
                null,
                false
        );
    }

    /**
     * Reads tenant-specific allowlist and blocklist policy entries.
     *
     * @param httpRequest servlet request
     * @return proxied policy list JSON
     */
    @GetMapping("/policy/lists")
    public ResponseEntity<String> getPolicyLists(HttpServletRequest httpRequest) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "policy:read",
                "GET",
                "/v1/policy/lists",
                null,
                traceId(httpRequest),
                null,
                false
        );
    }

    /**
     * Adds or updates a tenant-scoped allow/block policy entry.
     *
     * @param request policy entry DTO
     * @param httpRequest servlet request
     * @return proxied policy confirmation JSON
     */
    @PostMapping("/policy/lists")
    public ResponseEntity<String> upsertPolicyList(
            @Valid @RequestBody PolicyUpsertRequestDto request,
            HttpServletRequest httpRequest
    ) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "policy:write",
                "POST",
                "/v1/policy/lists",
                request,
                traceId(httpRequest),
                "policy.upserted",
                false
        );
    }

    /**
     * Deletes a tenant-scoped policy entry by Redis hash field.
     *
     * @param field policy entry field identifier
     * @param httpRequest servlet request
     * @return proxied deletion status JSON
     */
    @DeleteMapping("/policy/lists/{field}")
    public ResponseEntity<String> deletePolicyEntry(
            @PathVariable("field") String field,
            HttpServletRequest httpRequest
    ) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "policy:write",
                "DELETE",
                "/v1/policy/lists/" + field,
                null,
                traceId(httpRequest),
                "policy.deleted",
                false
        );
    }

    /**
     * Retrieves live Phase 3 fast-path telemetry scoped to the caller's tenant.
     *
     * @param httpRequest servlet request
     * @return proxied telemetry JSON
     */
    @GetMapping("/telemetry/fastpath")
    public ResponseEntity<String> getFastPathTelemetry(HttpServletRequest httpRequest) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "scan:read",
                "GET",
                "/v1/telemetry/fastpath",
                null,
                traceId(httpRequest),
                null,
                false
        );
    }

    /**
     * Registers a confirmed malicious URL in {@code bf:known_bad_urls} (ADMIN only).
     *
     * @param request Bloom add payload
     * @param httpRequest servlet request
     * @return proxied Bloom add confirmation
     */
    @PostMapping("/admin/bloom")
    public ResponseEntity<String> addToBloom(
            @Valid @RequestBody BloomAddRequestDto request,
            HttpServletRequest httpRequest
    ) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "admin:bloom",
                "POST",
                "/v1/admin/bloom",
                request,
                traceId(httpRequest),
                "admin.bloom_added",
                false
        );
    }

    /**
     * Hot-reloads the ONNX model artifact inside {@code inference-service} (ADMIN only).
     *
     * @param httpRequest servlet request
     * @return proxied model reload metadata
     */
    @PostMapping("/admin/model/reload")
    public ResponseEntity<String> reloadModel(HttpServletRequest httpRequest) {
        return gatewayRoutingService.forwardToInference(
                principal(httpRequest),
                "admin:model",
                "POST",
                "/v1/admin/model/reload",
                null,
                traceId(httpRequest),
                "admin.model_reloaded",
                false
        );
    }

    private GuardUrlPrincipal principal(HttpServletRequest request) {
        return (GuardUrlPrincipal) request.getAttribute(ZeroTrustAuthFilter.REQUEST_PRINCIPAL_ATTR);
    }

    private String traceId(HttpServletRequest request) {
        Object attr = request.getAttribute(ZeroTrustAuthFilter.REQUEST_TRACE_ID_ATTR);
        return attr != null ? attr.toString() : "cp-trace";
    }

    /**
     * Strict single URL scan DTO (forbids client {@code tenant_id} injection).
     *
     * @param url target URL
     * @param allowThreshold optional allow calibration threshold override
     * @param blockThreshold optional block calibration threshold override
     * @param uncertainBandSource optional uncertain band source
     * @param includeFeatures include lexical breakdown
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ScanRequestDto(
            @NotBlank @Size(min = 1, max = 4096) String url,
            @DecimalMin("0.0") @DecimalMax("1.0") Double allowThreshold,
            @DecimalMin("0.0") @DecimalMax("1.0") Double blockThreshold,
            @Pattern(regexp = "recommended|architecture|custom") String uncertainBandSource,
            Boolean includeFeatures
    ) {
    }

    /**
     * Strict batch URL scan DTO.
     *
     * @param urls non-empty list of up to 128 URLs
     * @param allowThreshold optional allow threshold override
     * @param blockThreshold optional block threshold override
     * @param uncertainBandSource optional uncertain band source
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record BatchScanRequestDto(
            @NotEmpty @Size(min = 1, max = 128) List<@NotBlank String> urls,
            @DecimalMin("0.0") @DecimalMax("1.0") Double allowThreshold,
            @DecimalMin("0.0") @DecimalMax("1.0") Double blockThreshold,
            @Pattern(regexp = "recommended|architecture|custom") String uncertainBandSource
    ) {
    }

    /**
     * Strict tenant allow/block policy entry DTO.
     *
     * @param targetType host or url_hash
     * @param targetValue normalized host or 64-hex hash
     * @param action allow or block
     */
    public record PolicyUpsertRequestDto(
            @NotBlank @Pattern(regexp = "host|url_hash") String targetType,
            @NotBlank @Size(min = 1, max = 512) String targetValue,
            @NotBlank @Pattern(regexp = "allow|block") String action
    ) {
    }

    /**
     * Strict admin Bloom filter URL payload.
     *
     * @param url confirmed malicious URL
     */
    public record BloomAddRequestDto(@NotBlank @Size(min = 1, max = 4096) String url) {
    }
}
