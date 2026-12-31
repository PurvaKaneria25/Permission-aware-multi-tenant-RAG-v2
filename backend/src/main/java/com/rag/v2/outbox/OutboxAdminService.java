package com.rag.v2.outbox;

import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class OutboxAdminService {

    private final RlsTransactionTemplate rls;

    public OutboxAdminService(RlsTransactionTemplate rls) {
        this.rls = rls;
    }

    public record OutboxAdminRow(
            long id,
            UUID tenantId,
            String entityType,
            UUID entityId,
            String operation,
            String status,
            int attempts,
            OffsetDateTime nextRetryAt,
            String lastError,
            OffsetDateTime createdAt,
            OffsetDateTime processedAt
    ) {}

    public List<OutboxAdminRow> list(TenantContext ctx, String status, int limit) {
        requireAdmin(ctx);
        int safeLimit = Math.max(1, Math.min(limit, 200));

        return rls.execute(ctx, jdbc -> jdbc.query(
                """
                SELECT id, tenant_id, entity_type, entity_id, operation, status,
                       attempts, next_retry_at, last_error, created_at, processed_at
                FROM index_outbox
                WHERE status = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (rs, i) -> new OutboxAdminRow(
                        rs.getLong("id"),
                        rs.getObject("tenant_id", UUID.class),
                        rs.getString("entity_type"),
                        rs.getObject("entity_id", UUID.class),
                        rs.getString("operation"),
                        rs.getString("status"),
                        rs.getInt("attempts"),
                        rs.getObject("next_retry_at", OffsetDateTime.class),
                        rs.getString("last_error"),
                        rs.getObject("created_at", OffsetDateTime.class),
                        rs.getObject("processed_at", OffsetDateTime.class)
                ),
                status.toUpperCase(),
                safeLimit
        ));
    }

    public Map<String, Object> replayOne(TenantContext ctx, long id) {
        requireAdmin(ctx);
        Integer updated = rls.execute(ctx, jdbc -> jdbc.update(
                """
                UPDATE index_outbox
                SET status = 'PENDING', attempts = 0, next_retry_at = NULL, last_error = NULL
                WHERE id = ? AND status = 'FAILED'
                """,
                id
        ));
        if (updated == null || updated == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No FAILED outbox row found for id " + id);
        }
        return Map.of("replayed", updated, "id", id);
    }

    public Map<String, Object> replayAllFailed(TenantContext ctx) {
        requireAdmin(ctx);
        Integer updated = rls.execute(ctx, jdbc -> jdbc.update(
                """
                UPDATE index_outbox
                SET status = 'PENDING', attempts = 0, next_retry_at = NULL, last_error = NULL
                WHERE status = 'FAILED'
                """
        ));
        return Map.of("replayed", updated == null ? 0 : updated);
    }

    private void requireAdmin(TenantContext ctx) {
        if (ctx == null || !"ADMIN".equals(ctx.role())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "ADMIN role required");
        }
    }
}
