package com.guardurl.controlplane.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.guardurl.controlplane.config.ApiException;
import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.logging.JsonRedactor;
import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.JwtService;
import com.guardurl.controlplane.security.LocalWorkspaceStore;
import com.guardurl.controlplane.security.TenantDbExecutor;
import jakarta.annotation.PreDestroy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;

/**
 * Proxies authenticated, RBAC-checked fast-path scan, policy, telemetry, and admin calls to
 * Phase 3 {@code inference-service} while preserving verified tenant context and recording scan summaries.
 */
@Service
public class GatewayRoutingService {

    private final ControlPlaneProperties properties;
    private final JwtService jwtService;
    private final TenantDbExecutor db;
    private final AuditLogService auditLogService;
    private final JsonRedactor redactor;
    private final ObjectMapper objectMapper;
    private final LocalWorkspaceStore localStore;
    private final HttpClient httpClient;
    private final ExecutorService asyncDbExecutor;

    /**
     * Initializes persistent HTTP/1.1 downstream client without local workspace fallback.
     *
     * @param properties control-plane settings
     * @param jwtService JWT signer for downstream propagation
     * @param db tenant-scoped DB executor
     * @param auditLogService tenant audit log service
     * @param redactor structured log sanitizer
     * @param objectMapper Jackson mapper
     */
    public GatewayRoutingService(
            ControlPlaneProperties properties,
            JwtService jwtService,
            TenantDbExecutor db,
            AuditLogService auditLogService,
            JsonRedactor redactor,
            ObjectMapper objectMapper
    ) {
        this(properties, jwtService, db, auditLogService, redactor, objectMapper, null);
    }

    /**
     * Initializes persistent HTTP/1.1 downstream client and virtual-thread DB writer.
     *
     * @param properties control-plane settings
     * @param jwtService JWT signer for downstream propagation
     * @param db tenant-scoped DB executor
     * @param auditLogService tenant audit log service
     * @param redactor structured log sanitizer
     * @param objectMapper Jackson mapper
     * @param localStore optional in-memory workspace fallback
     */
    @Autowired
    public GatewayRoutingService(
            ControlPlaneProperties properties,
            JwtService jwtService,
            TenantDbExecutor db,
            AuditLogService auditLogService,
            JsonRedactor redactor,
            ObjectMapper objectMapper,
            LocalWorkspaceStore localStore
    ) {
        this.properties = properties;
        this.jwtService = jwtService;
        this.db = db;
        this.auditLogService = auditLogService;
        this.redactor = redactor;
        this.objectMapper = objectMapper;
        this.localStore = localStore;
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofMillis(Math.max(300, properties.getInferenceConnectTimeoutMs())))
                .build();
        this.asyncDbExecutor = Executors.newVirtualThreadPerTaskExecutor();
    }

    /**
     * Releases virtual thread executor cleanly on shutdown.
     */
    @PreDestroy
    public void shutdown() {
        asyncDbExecutor.shutdown();
    }

    /**
     * Forwards an RBAC-validated HTTP request to downstream {@code inference-service}.
     *
     * @param principal verified security principal
     * @param requiredScope RBAC scope required for this route
     * @param method HTTP method (GET, POST, DELETE)
     * @param downstreamPath downstream endpoint path (e.g. /v1/scan)
     * @param requestPayload optional JSON-serializable DTO payload
     * @param traceId request trace identifier
     * @param auditActionOrNull optional audit action recorded on 2xx success
     * @param persistScanReport whether 200 single-scan result should be stored asynchronously
     * @return proxied JSON response entity with gateway latency header
     */
    public ResponseEntity<String> forwardToInference(
            GuardUrlPrincipal principal,
            String requiredScope,
            String method,
            String downstreamPath,
            Object requestPayload,
            String traceId,
            String auditActionOrNull,
            boolean persistScanReport
    ) {
        if (!principal.hasScope(requiredScope)) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "Role " + principal.role() + " lacks required scope: " + requiredScope
            );
        }

        long startNanos = System.nanoTime();
        String downstreamToken = resolveDownstreamBearer(principal);
        URI targetUri = URI.create(trimTrailingSlash(properties.getInferenceServiceUrl()) + downstreamPath);

        try {
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(targetUri)
                    .timeout(Duration.ofMillis(Math.max(500, properties.getInferenceRequestTimeoutMs())))
                    .header("Authorization", "Bearer " + downstreamToken)
                    .header("X-Trace-Id", traceId)
                    .header("Accept", MediaType.APPLICATION_JSON_VALUE);

            if (requestPayload != null) {
                String bodyJson = objectMapper.writeValueAsString(requestPayload);
                reqBuilder.header("Content-Type", MediaType.APPLICATION_JSON_VALUE);
                reqBuilder.method(method, HttpRequest.BodyPublishers.ofString(bodyJson));
            } else {
                reqBuilder.method(method, HttpRequest.BodyPublishers.noBody());
            }

            HttpResponse<String> upstream = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString());
            double gatewayMs = (System.nanoTime() - startNanos) / 1_000_000.0;
            String responseBody = upstream.body();

            if (upstream.statusCode() >= 200 && upstream.statusCode() < 300) {
                if (auditActionOrNull != null) {
                    auditLogService.record(
                            principal.tenantId(),
                            principal.userId(),
                            auditActionOrNull,
                            downstreamPath,
                            Map.of("status", upstream.statusCode())
                    );
                }
                if (persistScanReport) {
                    responseBody = enrichAndPersistSingleScan(principal, responseBody, gatewayMs);
                }
            }

            return ResponseEntity.status(upstream.statusCode())
                    .contentType(MediaType.APPLICATION_JSON)
                    .header("X-Control-Plane-Ms", String.format(Locale.US, "%.2f", gatewayMs))
                    .body(responseBody);
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            redactor.warn("inference_gateway_error", Map.of(
                    "tenant_id", principal.tenantId().toString(),
                    "path", downstreamPath,
                    "error", JsonRedactor.redactText(String.valueOf(ex.getMessage()))
            ));
            throw new ApiException(
                    HttpStatus.BAD_GATEWAY,
                    "Upstream inference-service unreachable at " + properties.getInferenceServiceUrl()
            );
        }
    }

    /**
     * Checks downstream {@code inference-service} readiness quickly without blocking.
     *
     * @return true when downstream inference /health returns 2xx
     */
    public boolean isInferenceHealthy() {
        try {
            URI healthUri = URI.create(trimTrailingSlash(properties.getInferenceServiceUrl()) + "/healthz");
            HttpRequest request = HttpRequest.newBuilder(healthUri)
                    .timeout(Duration.ofMillis(1200))
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (Exception ignore) {
            return false;
        }
    }

    private String resolveDownstreamBearer(GuardUrlPrincipal principal) {
        if (principal.rawJwtOrNull() != null && !"oauth2".equals(principal.authMethod())) {
            return principal.rawJwtOrNull();
        }
        return jwtService.issueToken(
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
                120L
        ).accessToken();
    }

    private String enrichAndPersistSingleScan(
            GuardUrlPrincipal principal,
            String upstreamJson,
            double gatewayMs
    ) {
        try {
            JsonNode tree = objectMapper.readTree(upstreamJson);
            if (tree instanceof ObjectNode obj) {
                obj.put("control_plane_ms", Math.round(gatewayMs * 100.0) / 100.0);
                asyncDbExecutor.execute(() -> persistScanSummary(principal.tenantId(), obj));
                return objectMapper.writeValueAsString(obj);
            }
        } catch (Exception ignore) {
            return upstreamJson;
        }
        return upstreamJson;
    }

    private void persistScanSummary(UUID tenantId, ObjectNode scanNode) {
        try {
            String scanIdStr = scanNode.path("scan_id").asText("");
            String urlHash = scanNode.path("url_hash").asText("");
            String rawUrl = JsonRedactor.redactUrl(scanNode.path("normalized_url").asText(""));
            String host = scanNode.path("normalized_host").asText("");
            if (scanIdStr.isBlank() || urlHash.length() != 64 || rawUrl.isBlank() || host.isBlank()) {
                return;
            }
            UUID scanId = UUID.fromString(scanIdStr);
            if (localStore != null && localStore.isFallbackPermitted()) {
                localStore.recordScan(tenantId, scanId, urlHash);
            }
            String verdict = mapDbVerdict(scanNode.path("verdict").asText("UNKNOWN"));
            double riskScore = Math.max(0.0, Math.min(1.0, scanNode.path("calibrated_prob").asDouble(0.0)));
            String featuresJson = scanNode.has("lexical_features")
                    ? objectMapper.writeValueAsString(scanNode.get("lexical_features"))
                    : "{}";

            db.inTenantContext(tenantId, jdbc -> jdbc.update(
                    "INSERT INTO scan_reports "
                            + "(id, tenant_id, url_hash, raw_url, normalized_host, verdict, "
                            + "risk_score, scan_stage, lexical_features) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, 'FAST_PATH', CAST(? AS jsonb)) "
                            + "ON CONFLICT DO NOTHING",
                    scanId,
                    tenantId,
                    urlHash,
                    rawUrl,
                    host,
                    verdict,
                    riskScore,
                    featuresJson
            ));
        } catch (Exception ex) {
            redactor.warn("scan_report_async_persist_skipped", Map.of(
                    "tenant_id", tenantId.toString(),
                    "reason", JsonRedactor.redactText(String.valueOf(ex.getMessage()))
            ));
        }
    }

    private String mapDbVerdict(String fastPathVerdict) {
        if (fastPathVerdict == null) {
            return "UNKNOWN";
        }
        return switch (fastPathVerdict.toUpperCase(Locale.ROOT)) {
            case "ALLOW", "ALLOW_OVERRIDE" -> "BENIGN";
            case "UNCERTAIN_SLOW_PATH" -> "SUSPICIOUS";
            case "BLOCK", "KNOWN_BAD_BLOOM", "BLOCK_OVERRIDE" -> "PHISHING";
            default -> "UNKNOWN";
        };
    }

    private String trimTrailingSlash(String baseUrl) {
        if (baseUrl.endsWith("/")) {
            return baseUrl.substring(0, baseUrl.length() - 1);
        }
        return baseUrl;
    }
}
