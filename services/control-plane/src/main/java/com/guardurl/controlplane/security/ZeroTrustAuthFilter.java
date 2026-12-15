package com.guardurl.controlplane.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardurl.controlplane.config.ApiException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces zero-trust credential resolution, rate limiting, and trace ID propagation before
 * controllers execute. Tenant context comes strictly from verified JWTs or SHA-256 API keys.
 */
@Component
public class ZeroTrustAuthFilter extends OncePerRequestFilter {

    public static final String REQUEST_PRINCIPAL_ATTR = "guardurl.principal";
    public static final String REQUEST_TRACE_ID_ATTR = "guardurl.traceId";
    public static final String REQUEST_START_NANOS_ATTR = "guardurl.startNanos";

    private final JwtService jwtService;
    private final ApiKeyAuthService apiKeyAuthService;
    private final SlidingWindowRateLimiter rateLimiter;
    private final ObjectMapper objectMapper;

    /**
     * Initializes zero-trust authentication filter.
     *
     * @param jwtService JWT verification service
     * @param apiKeyAuthService SHA-256 API key resolver
     * @param rateLimiter sliding-window quota limiter
     * @param objectMapper Jackson mapper for error payloads
     */
    public ZeroTrustAuthFilter(
            JwtService jwtService,
            ApiKeyAuthService apiKeyAuthService,
            SlidingWindowRateLimiter rateLimiter,
            ObjectMapper objectMapper
    ) {
        this.jwtService = jwtService;
        this.apiKeyAuthService = apiKeyAuthService;
        this.rateLimiter = rateLimiter;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        request.setAttribute(REQUEST_START_NANOS_ATTR, System.nanoTime());
        String traceId = resolveTraceId(request);
        request.setAttribute(REQUEST_TRACE_ID_ATTR, traceId);
        response.setHeader("X-Request-Id", traceId);

        if ("OPTIONS".equalsIgnoreCase(request.getMethod()) || isPublicPath(request.getRequestURI())) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            GuardUrlPrincipal principal = resolvePrincipal(request);
            SlidingWindowRateLimiter.RateLimitDecision quota = rateLimiter.checkAndConsume(
                    principal.tenantId(),
                    principal.keyPrefix(),
                    principal.rateLimitRpm()
            );
            response.setHeader("X-RateLimit-Limit", String.valueOf(quota.limit()));
            response.setHeader("X-RateLimit-Remaining", String.valueOf(quota.remaining()));
            response.setHeader("X-RateLimit-Reset", String.valueOf(quota.resetSeconds()));
            response.setHeader("X-RateLimit-Backend", quota.backend());

            if (!quota.allowed()) {
                response.setHeader("Retry-After", String.valueOf(quota.retryAfterSeconds()));
                writeError(
                        response,
                        HttpStatus.TOO_MANY_REQUESTS,
                        "Tenant rate limit exceeded for key prefix " + principal.keyPrefix()
                );
                return;
            }

            request.setAttribute(REQUEST_PRINCIPAL_ATTR, principal);
            List<SimpleGrantedAuthority> authorities = principal.scopes().stream()
                    .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
                    .toList();
            UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                    principal,
                    null,
                    authorities
            );
            SecurityContextHolder.getContext().setAuthentication(auth);
            filterChain.doFilter(request, response);
        } catch (ApiException ex) {
            writeError(response, ex.getStatus(), ex.getMessage());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private GuardUrlPrincipal resolvePrincipal(HttpServletRequest request) {
        String authorization = request.getHeader("Authorization");
        String apiKey = request.getHeader("X-API-Key");

        if (authorization != null && !authorization.isBlank()) {
            if (!authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Authorization header must use Bearer scheme");
            }
            String token = authorization.substring(7).trim();
            if (token.isEmpty()) {
                throw new ApiException(HttpStatus.UNAUTHORIZED, "Empty Bearer token");
            }
            return jwtService.verifyBearerToken(token);
        }

        if (apiKey != null && !apiKey.isBlank()) {
            return apiKeyAuthService.authenticateApiKey(apiKey);
        }

        throw new ApiException(
                HttpStatus.UNAUTHORIZED,
                "Missing authentication credentials (Bearer token or X-API-Key required)"
        );
    }

    private boolean isPublicPath(String uri) {
        return uri.equals("/health")
                || uri.equals("/actuator/health")
                || uri.equals("/actuator/health/liveness")
                || uri.equals("/actuator/health/readiness")
                || uri.equals("/actuator/prometheus")
                || uri.equals("/api/v1/auth/login")
                || uri.equals("/api/v1/auth/register")
                || uri.equals("/api/v1/auth/providers")
                || uri.equals("/api/v1/auth/oauth2/exchange")
                || uri.equals("/api/v1/auth/oauth2/complete")
                || uri.startsWith("/api/v1/auth/oauth2/authorize/")
                || uri.startsWith("/api/v1/auth/oauth2/callback/")
                || uri.equals("/api/v1/auth/demo")
                || uri.equals("/api/v1/auth/session");
    }

    private String resolveTraceId(HttpServletRequest request) {
        String incoming = request.getHeader("X-Request-Id");
        if (incoming != null && !incoming.isBlank() && incoming.length() <= 128) {
            return incoming.trim();
        }
        return "cp-" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }

    private void writeError(HttpServletResponse response, HttpStatus status, String detail) throws IOException {
        response.setStatus(status.value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader("WWW-Authenticate", "Bearer");
        }
        objectMapper.writeValue(response.getWriter(), Map.of("detail", detail));
    }
}
