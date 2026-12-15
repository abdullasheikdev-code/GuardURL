package com.guardurl.controlplane.config;

import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.guardurl.controlplane.logging.JsonRedactor;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Translates validation errors, unknown-field injection attempts (such as spoofed {@code tenant_id}),
 * and domain exceptions into consistent JSON error payloads without leaking internals.
 */
@RestControllerAdvice
public class RestExceptionHandler {

    private final JsonRedactor redactor;

    /**
     * Constructs global exception handler.
     *
     * @param redactor structured log redactor
     */
    public RestExceptionHandler(JsonRedactor redactor) {
        this.redactor = redactor;
    }

    /**
     * Handles structured domain API exceptions.
     *
     * @param ex raised ApiException
     * @return JSON error response matching status code
     */
    @ExceptionHandler(ApiException.class)
    public ResponseEntity<Map<String, String>> handleApiException(ApiException ex) {
        return ResponseEntity.status(ex.getStatus())
                .body(Map.of("detail", JsonRedactor.redactText(ex.getMessage())));
    }

    /**
     * Rejects malformed JSON or client attempts to inject forbidden fields like {@code tenant_id}.
     *
     * @param ex message readability failure
     * @return HTTP 400 with explicit detail
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadableJson(HttpMessageNotReadableException ex) {
        Throwable cause = ex.getMostSpecificCause();
        if (cause instanceof UnrecognizedPropertyException unrecognized) {
            String field = unrecognized.getPropertyName();
            if ("tenant_id".equals(field) || "tenantId".equals(field)) {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                        .body(Map.of(
                                "detail",
                                "tenant_id must come from verified authentication credentials, "
                                        + "never from request payloads"
                        ));
            }
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("detail", "Unknown request property: " + field));
        }
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("detail", "Malformed JSON request payload"));
    }

    /**
     * Handles bean validation constraint violations cleanly.
     *
     * @param ex validation failure
     * @return HTTP 422 response
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleValidation(MethodArgumentNotValidException ex) {
        String message = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> err.getField() + ": " + err.getDefaultMessage())
                .collect(Collectors.joining("; "));
        if (message.isBlank()) {
            message = "Request validation failed";
        }
        return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY)
                .body(Map.of("detail", message));
    }

    /**
     * Translates PostgreSQL outage or transaction pool failure into HTTP 503 cleanly.
     *
     * @param ex database or transaction exception
     * @return HTTP 503 Service Unavailable JSON response
     */
    @ExceptionHandler({DataAccessException.class, TransactionException.class})
    public ResponseEntity<Map<String, String>> handleDatabaseUnavailable(Exception ex) {
        redactor.warn("database_unavailable", Map.of(
                "exception_type", ex.getClass().getSimpleName(),
                "message", JsonRedactor.redactText(String.valueOf(ex.getMessage()))
        ));
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("detail", "PostgreSQL control-plane database is unavailable"));
    }

    /**
     * Catches unexpected errors and redacts any embedded tokens or URL credentials from logs.
     *
     * @param ex unexpected exception
     * @return HTTP 500 JSON response
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleGeneric(Exception ex) {
        redactor.warn("unhandled_control_plane_exception", Map.of(
                "exception_type", ex.getClass().getSimpleName(),
                "message", JsonRedactor.redactText(String.valueOf(ex.getMessage()))
        ));
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("detail", "Internal control-plane error"));
    }
}
