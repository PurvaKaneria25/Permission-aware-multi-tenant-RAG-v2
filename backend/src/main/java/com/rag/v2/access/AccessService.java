package com.rag.v2.access;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rag.v2.audit.AuditLogService;
import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.HmacRequestSigner;
import com.rag.v2.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;

@Service
public class AccessService {

    private final RlsTransactionTemplate rls;
    private final AuditLogService audit;
    private final ObjectMapper mapper;
    private final HmacRequestSigner hmacSigner;

    public AccessService(
            RlsTransactionTemplate rls,
            AuditLogService audit,
            ObjectMapper mapper,
            HmacRequestSigner hmacSigner
    ) {
        this.rls = rls;
        this.audit = audit;
        this.mapper = mapper;
        this.hmacSigner = hmacSigner;
    }

    public AccessDtos.AccessRequestResponse submitRequest(
            TenantContext ctx, AccessDtos.CreateAccessRequest req
    ) {
        UUID reqId = UUID.randomUUID();
        return rls.execute(ctx, jdbc -> {
            jdbc.update(
                    """
                    INSERT INTO access_requests (id, tenant_id, document_id, requester_id, reason, requested_hours)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    reqId, ctx.tenantId(), req.documentId(), ctx.userId(), req.reason(), req.requestedHours()
            );

            audit.append(jdbc, ctx, "ACCESS_REQUEST_CREATED", toJson(Map.of(
                    "requestId", reqId.toString(),
                    "documentId", req.documentId().toString(),
                    "requestedHours", req.requestedHours()
            )));

            return new AccessDtos.AccessRequestResponse(
                    reqId, req.documentId(), ctx.userId(), req.reason(),
                    req.requestedHours(), "PENDING", OffsetDateTime.now()
            );
        });
    }

    public AccessDtos.GrantResponse decideRequest(
            TenantContext ctx, UUID requestId, AccessDtos.DecisionRequest decision
    ) {
        requireAdmin(ctx);
        return rls.execute(ctx, jdbc -> {
            var rows = jdbc.query(
                    "SELECT document_id, requester_id, requested_hours, status FROM access_requests WHERE id = ?",
                    (rs, i) -> Map.of(
                            "documentId", rs.getObject("document_id", UUID.class),
                            "requesterId", rs.getObject("requester_id", UUID.class),
                            "hours", rs.getInt("requested_hours"),
                            "status", rs.getString("status")
                    ),
                    requestId
            );
            if (rows.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Access request not found");
            }
            var row = rows.getFirst();
            if (!"PENDING".equals(row.get("status"))) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Access request already decided");
            }

            String newStatus = decision.approved() ? "APPROVED" : "REJECTED";
            jdbc.update(
                    """
                    UPDATE access_requests
                    SET status = ?, reviewed_by = ?, decision_note = ?, reviewed_at = NOW()
                    WHERE id = ?
                    """,
                    newStatus, ctx.userId(), decision.decisionNote(), requestId
            );

            UUID docId = (UUID) row.get("documentId");
            UUID requesterId = (UUID) row.get("requesterId");
            int hours = (int) row.get("hours");

            if (!decision.approved()) {
                audit.append(jdbc, ctx, "ACCESS_REQUEST_REJECTED", toJson(Map.of(
                        "requestId", requestId.toString(), "documentId", docId.toString()
                )));
                return null;
            }

            UUID grantId = UUID.randomUUID();
            OffsetDateTime expiresAt = OffsetDateTime.now().plusHours(hours);
            jdbc.update(
                    """
                    INSERT INTO doc_grants (id, tenant_id, document_id, user_id, granted_by, access_level, expires_at)
                    VALUES (?, ?, ?, ?, ?, 'READ', ?)
                    """,
                    grantId, ctx.tenantId(), docId, requesterId, ctx.userId(), expiresAt
            );

            String payload = toJson(Map.of(
                    "grantId", grantId.toString(),
                    "documentId", docId.toString(),
                    "userId", requesterId.toString(),
                    "expiresAt", expiresAt.toString()
            ));
            jdbc.update(
                    "INSERT INTO index_outbox (tenant_id, entity_type, entity_id, operation, payload) VALUES (?, 'GRANT', ?, 'UPSERT', ?::jsonb)",
                    ctx.tenantId(), grantId, payload
            );
            audit.append(jdbc, ctx, "GRANT_APPROVED", payload);

            return new AccessDtos.GrantResponse(grantId, docId, requesterId, ctx.userId(), "READ", expiresAt, true);
        });
    }

    public void revokeGrant(TenantContext ctx, UUID grantId) {
        requireAdmin(ctx);
        rls.execute(ctx, jdbc -> {
            int updated = jdbc.update(
                    "UPDATE doc_grants SET is_active = FALSE, revoked_at = NOW() WHERE id = ? AND is_active = TRUE",
                    grantId
            );
            if (updated == 0) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Active grant not found");
            }

            String payload = toJson(Map.of("grantId", grantId.toString(), "reason", "ADMIN_REVOKE"));
            jdbc.update(
                    "INSERT INTO index_outbox (tenant_id, entity_type, entity_id, operation, payload) VALUES (?, 'GRANT', ?, 'REVOKE', ?::jsonb)",
                    ctx.tenantId(), grantId, payload
            );
            audit.append(jdbc, ctx, "GRANT_REVOKED", payload);
            return null;
        });
        try {
            hmacSigner.postJson(
                    "/internal/cache/invalidate",
                    ctx,
                    toJson(Map.of("scope", "tenant"))
            );
        } catch (Exception ignored) {
        }
    }

    private void requireAdmin(TenantContext ctx) {
        if (!"ADMIN".equals(ctx.role())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only ADMIN can manage access grants");
        }
    }

    private String toJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialization failed", e);
        }
    }
}