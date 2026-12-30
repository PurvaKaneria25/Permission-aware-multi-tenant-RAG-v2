package com.rag.v2.access;

import com.rag.v2.audit.AuditLogService;
import com.rag.v2.security.TenantContext;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api")
public class AccessController {

    private final AccessService accessService;
    private final AuditLogService auditLogService;

    public AccessController(AccessService accessService, AuditLogService auditLogService) {
        this.accessService = accessService;
        this.auditLogService = auditLogService;
    }

    @PostMapping("/access-requests")
    @ResponseStatus(HttpStatus.CREATED)
    public AccessDtos.AccessRequestResponse createRequest(
            @AuthenticationPrincipal TenantContext ctx,
            @Valid @RequestBody AccessDtos.CreateAccessRequest req
    ) {
        return accessService.submitRequest(ctx, req);
    }

    @PostMapping("/access-requests/{id}/decision")
    public ResponseEntity<AccessDtos.GrantResponse> decide(
            @AuthenticationPrincipal TenantContext ctx,
            @PathVariable UUID id,
            @Valid @RequestBody AccessDtos.DecisionRequest decision
    ) {
        var grant = accessService.decideRequest(ctx, id, decision);
        return grant == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(grant);
    }

    @PostMapping("/grants/{grantId}/revoke")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revokeGrant(
            @AuthenticationPrincipal TenantContext ctx,
            @PathVariable UUID grantId
    ) {
        accessService.revokeGrant(ctx, grantId);
    }

    @GetMapping("/audit/verify")
    public AuditLogService.ChainVerificationResult verifyAuditChain(
            @AuthenticationPrincipal TenantContext ctx
    ) {
        return auditLogService.verifyChain(ctx);
    }
}