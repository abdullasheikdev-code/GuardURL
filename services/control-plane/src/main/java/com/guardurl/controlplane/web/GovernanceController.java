package com.guardurl.controlplane.web;

import com.guardurl.controlplane.security.GuardUrlPrincipal;
import com.guardurl.controlplane.security.ZeroTrustAuthFilter;
import com.guardurl.controlplane.service.AuditLogService;
import com.guardurl.controlplane.service.FeedbackService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes tenant-scoped analyst feedback submission (persisted in PostgreSQL and published to Kafka)
 * plus immutable tenant security audit logs under PostgreSQL RLS.
 */
@RestController
@RequestMapping("/api/v1")
public class GovernanceController {

    private final FeedbackService feedbackService;
    private final AuditLogService auditLogService;

    /**
     * Constructs governance controller for analyst feedback and audit logs.
     *
     * @param feedbackService feedback persistence and Kafka producer service
     * @param auditLogService tenant audit log reader
     */
    public GovernanceController(FeedbackService feedbackService, AuditLogService auditLogService) {
        this.feedbackService = feedbackService;
        this.auditLogService = auditLogService;
    }

    /**
     * Submits a verified analyst label for a scan belonging to the caller's tenant.
     *
     * @param request feedback DTO
     * @param httpRequest servlet request
     * @return saved feedback confirmation
     */
    @PostMapping("/feedback")
    public ResponseEntity<FeedbackService.FeedbackRecordResponse> submitFeedback(
            @Valid @RequestBody SubmitFeedbackRequest request,
            HttpServletRequest httpRequest
    ) {
        GuardUrlPrincipal principal = principal(httpRequest);
        Object traceAttr = httpRequest.getAttribute(ZeroTrustAuthFilter.REQUEST_TRACE_ID_ATTR);
        String traceId = traceAttr != null ? traceAttr.toString() : "cp-feedback";
        FeedbackService.FeedbackRecordResponse saved = feedbackService.submitFeedback(
                principal,
                request.scanId(),
                request.trueLabel(),
                request.notes(),
                traceId
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(saved);
    }

    /**
     * Lists recent analyst feedback labels scoped strictly to the caller's tenant.
     *
     * @param limit max rows
     * @param httpRequest servlet request
     * @return list wrapper JSON
     */
    @GetMapping("/feedback")
    public ResponseEntity<Map<String, Object>> listFeedback(
            @RequestParam(name = "limit", defaultValue = "30") int limit,
            HttpServletRequest httpRequest
    ) {
        List<FeedbackService.FeedbackRecordResponse> items = feedbackService.listFeedback(
                principal(httpRequest),
                limit
        );
        return ResponseEntity.ok(Map.of("items", items, "count", items.size()));
    }

    /**
     * Lists recent immutable audit logs for the caller's tenant under PostgreSQL RLS.
     *
     * @param limit max rows
     * @param httpRequest servlet request
     * @return audit logs JSON
     */
    @GetMapping("/audit-logs")
    public ResponseEntity<Map<String, Object>> listAuditLogs(
            @RequestParam(name = "limit", defaultValue = "40") int limit,
            HttpServletRequest httpRequest
    ) {
        List<AuditLogService.AuditLogItem> items = auditLogService.listRecent(
                principal(httpRequest),
                limit
        );
        return ResponseEntity.ok(Map.of("items", items, "count", items.size()));
    }

    private GuardUrlPrincipal principal(HttpServletRequest request) {
        return (GuardUrlPrincipal) request.getAttribute(ZeroTrustAuthFilter.REQUEST_PRINCIPAL_ATTR);
    }

    /**
     * Strict analyst feedback payload DTO.
     *
     * @param scanId target scan UUID in the authenticated tenant
     * @param trueLabel ground-truth classification (BENIGN, PHISHING, MALICIOUS)
     * @param notes optional analyst notes
     */
    public record SubmitFeedbackRequest(
            @NotNull UUID scanId,
            @NotBlank String trueLabel,
            @Size(max = 4000) String notes
    ) {
    }
}
