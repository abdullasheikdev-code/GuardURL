package com.guardurl.controlplane.web;

import com.guardurl.controlplane.config.ControlPlaneProperties;
import com.guardurl.controlplane.config.SchemaBootstrapService;
import com.guardurl.controlplane.security.SlidingWindowRateLimiter;
import com.guardurl.controlplane.security.TenantDbExecutor;
import com.guardurl.controlplane.service.GatewayRoutingService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Unauthenticated liveness and dependency readiness endpoint matching platform health conventions.
 */
@RestController
public class HealthController {

    private final TenantDbExecutor db;
    private final SlidingWindowRateLimiter rateLimiter;
    private final GatewayRoutingService gatewayRoutingService;
    private final ControlPlaneProperties properties;
    private SchemaBootstrapService schemaBootstrapService;

    /**
     * Constructs health controller.
     *
     * @param db PostgreSQL readiness probe
     * @param rateLimiter Redis sliding-window health check
     * @param gatewayRoutingService inference-service readiness probe
     * @param properties runtime settings
     */
    public HealthController(
            TenantDbExecutor db,
            SlidingWindowRateLimiter rateLimiter,
            GatewayRoutingService gatewayRoutingService,
            ControlPlaneProperties properties
    ) {
        this.db = db;
        this.rateLimiter = rateLimiter;
        this.gatewayRoutingService = gatewayRoutingService;
        this.properties = properties;
    }

    @Autowired(required = false)
    public void setSchemaBootstrapService(SchemaBootstrapService schemaBootstrapService) {
        this.schemaBootstrapService = schemaBootstrapService;
    }

    /**
     * Reports control-plane status and subsystem connectivity without exposing secrets.
     *
     * @return health status payload
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        boolean postgresUp = db.isHealthy();
        if (postgresUp && schemaBootstrapService != null && !schemaBootstrapService.isSchemaReady()) {
            schemaBootstrapService.ensureInitialized();
        }
        boolean redisUp = rateLimiter.isRedisHealthy();
        boolean inferenceUp = gatewayRoutingService.isInferenceHealthy();

        Map<String, Object> payload = new LinkedHashMap<>();
        String statusValue = (postgresUp && inferenceUp)
                ? "ok"
                : (inferenceUp && properties.isAllowDemoAuth() ? "local_mode" : "degraded");
        payload.put("status", statusValue);
        payload.put("service", "control-plane");
        payload.put("environment", properties.getEnvironment());
        payload.put("persistence_mode", postgresUp ? "postgresql_rls" : "local_session_fallback");
        payload.put("postgres_connected", postgresUp);
        if (schemaBootstrapService != null) {
            payload.put("schema_ready", schemaBootstrapService.isSchemaReady());
            if (schemaBootstrapService.getLastError() != null) {
                payload.put("schema_error", schemaBootstrapService.getLastError());
            }
        }
        payload.put("redis_connected", redisUp);
        payload.put("inference_service_connected", inferenceUp);
        payload.put("rate_limit_mode", redisUp ? "redis" : "memory_fallback");
        return ResponseEntity.ok(payload);
    }
}
