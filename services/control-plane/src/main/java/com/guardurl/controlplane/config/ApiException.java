package com.guardurl.controlplane.config;

import org.springframework.http.HttpStatus;

/**
 * Domain exception mapped deterministically to JSON HTTP error responses.
 */
public class ApiException extends RuntimeException {

    private final HttpStatus status;

    /**
     * Creates an exception carrying an HTTP status and safe user-facing detail message.
     *
     * @param status HTTP status code
     * @param detail safe error summary without secrets
     */
    public ApiException(HttpStatus status, String detail) {
        super(detail);
        this.status = status;
    }

    /**
     * Returns the target HTTP response status.
     *
     * @return HTTP status
     */
    public HttpStatus getStatus() {
        return status;
    }
}
