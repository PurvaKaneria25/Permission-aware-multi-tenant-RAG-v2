package com.rag.v2.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.TenantContext;

@Service
public class AuditLogService {

    public static final String GENESIS_HASH = "0".repeat(64);
    private final RlsTransactionTemplate rls;

    public AuditLogService(RlsTransactionTemplate rls) {
        this.rls = rls;
    }

    /**
     * Appends a hash-chained audit entry inside an existing RLS transaction.
     * NOTE: Caller must already be inside RlsTransactionTemplate.execute(...).
     */
    public String append( //method inserts a new activity into the database
            JdbcTemplate jdbc,
            TenantContext ctx,
            String eventType,
            String payloadJson
    ) {
        String prevHash = jdbc.query(
                "SELECT entry_hash FROM audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                rs -> rs.next() ? rs.getString("entry_hash") : GENESIS_HASH,
                ctx.tenantId()
        );
        if (prevHash == null) {
            prevHash = GENESIS_HASH;
        }

        String payloadDigest = sha256Hex(payloadJson == null ? "{}" : payloadJson);
        String entryHash = computeEntryHash(prevHash, ctx.tenantId(), ctx.userId(), eventType, payloadDigest);

        jdbc.update(
                """
                INSERT INTO audit_logs (tenant_id, actor_id, event_type, payload_digest, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                ctx.tenantId(),
                ctx.userId(),
                eventType,
                payloadDigest,
                prevHash,
                entryHash
        );
        return entryHash;
    }

    /**
     * Verifies the entire SHA-256 chain for the caller's tenant.
     * Must be called by an ADMIN (enforced by audit_logs_select_policy in 02_rls.sql).
     */
    public ChainVerificationResult verifyChain(TenantContext ctx) { //method checks whether audit records have been tampered with
        if (!"ADMIN".equals(ctx.role())) {
            throw new SecurityException("Only ADMIN can verify audit logs");
        }
        return rls.execute(ctx, jdbc -> {
            List<AuditRow> rows = jdbc.query(
                    """
                    SELECT id, tenant_id, actor_id, event_type, payload_digest, prev_hash, entry_hash
                    FROM audit_logs
                    ORDER BY id ASC
                    """,
                    (rs, i) -> new AuditRow(
                            rs.getLong("id"),
                            rs.getObject("tenant_id", UUID.class),
                            rs.getObject("actor_id", UUID.class),
                            rs.getString("event_type"),
                            rs.getString("payload_digest"),
                            rs.getString("prev_hash"),
                            rs.getString("entry_hash")
                    )
            );

            String expectedPrev = GENESIS_HASH;
            for (AuditRow row : rows) {
                if (!expectedPrev.equals(row.prevHash())) {
                    return new ChainVerificationResult(false, rows.size(), row.id(),
                            "prev_hash mismatch at row " + row.id());
                }
                String recomputed = computeEntryHash(
                        row.prevHash(), row.tenantId(), row.actorId(), row.eventType(), row.payloadDigest()
                );
                if (!recomputed.equals(row.entryHash())) {
                    return new ChainVerificationResult(false, rows.size(), row.id(),
                            "entry_hash mismatch at row " + row.id());
                }
                expectedPrev = row.entryHash();
            }
            return new ChainVerificationResult(true, rows.size(), null, "OK");
        });
    }

    public static String computeEntryHash( //Combines the audit record's information into one string
            String prevHash, UUID tenantId, UUID actorId, String eventType, String payloadDigest
    ) {
        String actor = actorId == null ? "" : actorId.toString();
        String canonical = String.join("|", prevHash, tenantId.toString(), actor, eventType, payloadDigest);
        return sha256Hex(canonical);
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 failed", e);
        }
    }

    public record AuditRow(
            long id, UUID tenantId, UUID actorId, String eventType,
            String payloadDigest, String prevHash, String entryHash
    ) {}

    public record ChainVerificationResult(
            boolean valid, int checkedCount, Long brokenAtId, String reason
    ) {}
}