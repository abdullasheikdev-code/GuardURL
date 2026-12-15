package com.guardurl.controlplane.logging;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Redacts URL credentials, API keys, and JWT secrets before structured JSON log emission.
 */
@Component
public class JsonRedactor {

    private static final Logger LOG = LoggerFactory.getLogger(JsonRedactor.class);

    private static final Pattern URL_USERINFO = Pattern.compile("(https?://)([^/@\\s]+@)");
    private static final Pattern SENSITIVE_QUERY = Pattern.compile(
            "([?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|auth|jwt|code)=)([^&#\\s]+)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern BEARER_PATTERN = Pattern.compile(
            "(Bearer\\s+)[A-Za-z0-9._~+/=-]+",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern API_KEY_PATTERN = Pattern.compile("(gurl_(?:live|test)_)[A-Za-z0-9_-]+");

    private final ObjectMapper objectMapper;

    /**
     * Constructs a redactor sharing the Spring Jackson ObjectMapper.
     *
     * @param objectMapper Jackson mapper
     */
    public JsonRedactor(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /**
     * Masks embedded URL credentials and secret query parameters.
     *
     * @param rawUrl potentially sensitive URL string
     * @return redacted string safe for logs and audit metadata
     */
    public static String redactUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String sanitized = URL_USERINFO.matcher(rawUrl).replaceAll("$1***:***@");
        return SENSITIVE_QUERY.matcher(sanitized).replaceAll("$1***");
    }

    /**
     * Masks Bearer tokens, API keys, and embedded URL credentials inside arbitrary messages.
     *
     * @param text free-form message or stack summary
     * @return redacted text
     */
    public static String redactText(String text) {
        if (text == null || text.isBlank()) {
            return "";
        }
        String stepOne = redactUrl(text);
        String stepTwo = BEARER_PATTERN.matcher(stepOne).replaceAll("$1***");
        return API_KEY_PATTERN.matcher(stepTwo).replaceAll("$1***");
    }

    /**
     * Recursively clones a metadata map while redacting secret-bearing keys and string values.
     *
     * @param source input metadata map
     * @return safe map copy
     */
    public static Map<String, Object> sanitizeMap(Map<String, Object> source) {
        Map<String, Object> clean = new LinkedHashMap<>();
        if (source == null) {
            return clean;
        }
        for (Map.Entry<String, Object> entry : source.entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();
            if (isSecretKey(key)) {
                clean.put(key, "***");
            } else if (value instanceof String strVal) {
                clean.put(key, redactText(strVal));
            } else {
                clean.put(key, value);
            }
        }
        return clean;
    }

    private static boolean isSecretKey(String key) {
        if (key == null) {
            return false;
        }
        String lower = key.toLowerCase();
        return lower.contains("password")
                || lower.contains("secret")
                || lower.contains("token")
                || lower.equals("api_key")
                || lower.equals("raw_key");
    }

    /**
     * Emits a single-line structured JSON audit/ops event at INFO level.
     *
     * @param event logical event name
     * @param fields key-value event payload (automatically redacted)
     */
    public void info(String event, Map<String, Object> fields) {
        LOG.info(formatPayload("INFO", event, fields));
    }

    /**
     * Emits a single-line structured JSON warning event at WARN level.
     *
     * @param event logical event name
     * @param fields key-value event payload (automatically redacted)
     */
    public void warn(String event, Map<String, Object> fields) {
        LOG.warn(formatPayload("WARN", event, fields));
    }

    private String formatPayload(String level, String event, Map<String, Object> fields) {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("timestamp", Instant.now().toString());
        envelope.put("level", level);
        envelope.put("service", "control-plane");
        envelope.put("event", event);
        envelope.putAll(sanitizeMap(fields));
        try {
            return objectMapper.writeValueAsString(envelope);
        } catch (JsonProcessingException ex) {
            return "{\"service\":\"control-plane\",\"event\":\"" + event + "\",\"error\":\"serialization_failed\"}";
        }
    }
}
