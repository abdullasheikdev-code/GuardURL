package com.guardurl.controlplane.config;

import java.util.Arrays;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Strongly typed runtime properties for the GuardURL control-plane service.
 */
@ConfigurationProperties(prefix = "guardurl")
public class ControlPlaneProperties {

    private String environment = "local";
    private String jwtSecret = "replace-with-local-dev-jwt-secret-placeholder";
    private String jwtIssuer = "guardurl-auth";
    private String jwtAudience = "guardurl-api";
    private long jwtTtlSeconds = 3600L;
    private String oauth2JwkSetUri = "";
    private boolean allowDemoAuth = true;
    private String inferenceServiceUrl = "http://127.0.0.1:8001";
    private String corsOrigins = "http://127.0.0.1:3000,http://localhost:3000";
    private int defaultRateLimitRpm = 600;
    private boolean kafkaFeedbackEnabled = true;
    private String kafkaFeedbackTopic = "feedback.labels";
    private String kafkaFeedbackDlqTopic = "feedback.labels.dlq";
    private long redisCircuitBreakerSeconds = 10L;
    private int inferenceConnectTimeoutMs = 1500;
    private int inferenceRequestTimeoutMs = 5000;
    private String googleClientId = "";
    private String googleClientSecret = "";
    private String githubClientId = "";
    private String githubClientSecret = "";
    private String oktaIssuer = "";
    private String oktaClientId = "";
    private String oktaClientSecret = "";
    private String publicWebOrigin = "http://127.0.0.1:3000";
    private String publicGatewayOrigin = "http://127.0.0.1:3000/gateway";

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public String getJwtSecret() {
        return jwtSecret;
    }

    public void setJwtSecret(String jwtSecret) {
        this.jwtSecret = jwtSecret;
    }

    public String getJwtIssuer() {
        return jwtIssuer;
    }

    public void setJwtIssuer(String jwtIssuer) {
        this.jwtIssuer = jwtIssuer;
    }

    public String getJwtAudience() {
        return jwtAudience;
    }

    public void setJwtAudience(String jwtAudience) {
        this.jwtAudience = jwtAudience;
    }

    public long getJwtTtlSeconds() {
        return jwtTtlSeconds;
    }

    public void setJwtTtlSeconds(long jwtTtlSeconds) {
        this.jwtTtlSeconds = jwtTtlSeconds;
    }

    public String getOauth2JwkSetUri() {
        return oauth2JwkSetUri;
    }

    public void setOauth2JwkSetUri(String oauth2JwkSetUri) {
        this.oauth2JwkSetUri = oauth2JwkSetUri;
    }

    public boolean isAllowDemoAuth() {
        return allowDemoAuth;
    }

    public void setAllowDemoAuth(boolean allowDemoAuth) {
        this.allowDemoAuth = allowDemoAuth;
    }

    public String getInferenceServiceUrl() {
        return inferenceServiceUrl;
    }

    public void setInferenceServiceUrl(String inferenceServiceUrl) {
        this.inferenceServiceUrl = inferenceServiceUrl;
    }

    public String getCorsOrigins() {
        return corsOrigins;
    }

    public void setCorsOrigins(String corsOrigins) {
        this.corsOrigins = corsOrigins;
    }

    /**
     * Parses comma-separated explicit CORS origin allowlist entries.
     *
     * @return trimmed list of allowed origins
     */
    public List<String> getCorsOriginList() {
        return Arrays.stream(corsOrigins.split(","))
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .toList();
    }

    public int getDefaultRateLimitRpm() {
        return defaultRateLimitRpm;
    }

    public void setDefaultRateLimitRpm(int defaultRateLimitRpm) {
        this.defaultRateLimitRpm = defaultRateLimitRpm;
    }

    public boolean isKafkaFeedbackEnabled() {
        return kafkaFeedbackEnabled;
    }

    public void setKafkaFeedbackEnabled(boolean kafkaFeedbackEnabled) {
        this.kafkaFeedbackEnabled = kafkaFeedbackEnabled;
    }

    public String getKafkaFeedbackTopic() {
        return kafkaFeedbackTopic;
    }

    public void setKafkaFeedbackTopic(String kafkaFeedbackTopic) {
        this.kafkaFeedbackTopic = kafkaFeedbackTopic;
    }

    public String getKafkaFeedbackDlqTopic() {
        return kafkaFeedbackDlqTopic;
    }

    public void setKafkaFeedbackDlqTopic(String kafkaFeedbackDlqTopic) {
        this.kafkaFeedbackDlqTopic = kafkaFeedbackDlqTopic;
    }

    public long getRedisCircuitBreakerSeconds() {
        return redisCircuitBreakerSeconds;
    }

    public void setRedisCircuitBreakerSeconds(long redisCircuitBreakerSeconds) {
        this.redisCircuitBreakerSeconds = redisCircuitBreakerSeconds;
    }

    public int getInferenceConnectTimeoutMs() {
        return inferenceConnectTimeoutMs;
    }

    public void setInferenceConnectTimeoutMs(int inferenceConnectTimeoutMs) {
        this.inferenceConnectTimeoutMs = inferenceConnectTimeoutMs;
    }

    public int getInferenceRequestTimeoutMs() {
        return inferenceRequestTimeoutMs;
    }

    public void setInferenceRequestTimeoutMs(int inferenceRequestTimeoutMs) {
        this.inferenceRequestTimeoutMs = inferenceRequestTimeoutMs;
    }

    public String getGoogleClientId() {
        return googleClientId;
    }

    public void setGoogleClientId(String googleClientId) {
        this.googleClientId = googleClientId;
    }

    public String getGoogleClientSecret() {
        return googleClientSecret;
    }

    public void setGoogleClientSecret(String googleClientSecret) {
        this.googleClientSecret = googleClientSecret;
    }

    public String getGithubClientId() {
        return githubClientId;
    }

    public void setGithubClientId(String githubClientId) {
        this.githubClientId = githubClientId;
    }

    public String getGithubClientSecret() {
        return githubClientSecret;
    }

    public void setGithubClientSecret(String githubClientSecret) {
        this.githubClientSecret = githubClientSecret;
    }

    public String getOktaIssuer() {
        return oktaIssuer;
    }

    public void setOktaIssuer(String oktaIssuer) {
        this.oktaIssuer = oktaIssuer;
    }

    public String getOktaClientId() {
        return oktaClientId;
    }

    public void setOktaClientId(String oktaClientId) {
        this.oktaClientId = oktaClientId;
    }

    public String getOktaClientSecret() {
        return oktaClientSecret;
    }

    public void setOktaClientSecret(String oktaClientSecret) {
        this.oktaClientSecret = oktaClientSecret;
    }

    public String getPublicWebOrigin() {
        return publicWebOrigin;
    }

    public void setPublicWebOrigin(String publicWebOrigin) {
        this.publicWebOrigin = publicWebOrigin;
    }

    public String getPublicGatewayOrigin() {
        return publicGatewayOrigin;
    }

    public void setPublicGatewayOrigin(String publicGatewayOrigin) {
        this.publicGatewayOrigin = publicGatewayOrigin;
    }
}
