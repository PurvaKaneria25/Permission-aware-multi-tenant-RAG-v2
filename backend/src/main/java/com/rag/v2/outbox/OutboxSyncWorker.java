package com.rag.v2.outbox;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Array;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@Component
public class OutboxSyncWorker {

    private static final Logger log = LoggerFactory.getLogger(OutboxSyncWorker.class);

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final ObjectMapper mapper;
    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private final String esUrl;
    private final String esIndex;
    private final int batchSize;
    private final int maxAttempts;

    private final int revokeMaxAttempts;
    private final long baseBackoffSeconds;
    private final long maxBackoffSeconds;

    public OutboxSyncWorker(
            JdbcTemplate jdbc,
            TransactionTemplate tx,
            ObjectMapper mapper,
            @Value("${app.elasticsearch.url:http://127.0.0.1:9200}") String esUrl,
            @Value("${app.elasticsearch.index:rag_v2_chunks}") String esIndex,
            @Value("${app.outbox.batch-size:20}") int batchSize,
            @Value("${app.outbox.max-attempts:5}") int maxAttempts,
            @Value("${app.outbox.revoke-max-attempts:20}") int revokeMaxAttempts,
            @Value("${app.outbox.base-backoff-seconds:5}") long baseBackoffSeconds,
            @Value("${app.outbox.max-backoff-seconds:300}") long maxBackoffSeconds
    ) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.mapper = mapper;
        this.esUrl = esUrl.replaceAll("/+$", "");
        this.esIndex = esIndex;
        this.batchSize = batchSize;
        this.maxAttempts = maxAttempts;
        this.revokeMaxAttempts = revokeMaxAttempts;
        this.baseBackoffSeconds = baseBackoffSeconds;
        this.maxBackoffSeconds = maxBackoffSeconds;
    }

    @Scheduled(fixedDelayString = "${app.outbox.poll-interval-ms:3000}")
    public void poll() {
        List<UUID> tenantIds = jdbc.queryForList(
                "SELECT id FROM tenants WHERE is_active = TRUE",
                UUID.class
        );
        for (UUID tenantId : tenantIds) {
            try {
                processTenantBatch(tenantId);
            } catch (Exception e) {
                log.warn("Outbox poll failed for tenant {}: {}", tenantId, e.getMessage());
            }
        }
    }

    void processTenantBatch(UUID tenantId) {
        List<OutboxRow> claimed = tx.execute(status -> {
            setTenantSession(tenantId);
            List<OutboxRow> rows = jdbc.query(
                    """
                    SELECT id, tenant_id, entity_type, entity_id, operation, payload::text AS payload, attempts
                    FROM index_outbox
                    WHERE status = 'PENDING'
                      AND (next_retry_at IS NULL OR next_retry_at <= NOW())
                    ORDER BY id ASC
                    LIMIT ?
                    FOR UPDATE SKIP LOCKED
                    """,
                    (rs, i) -> new OutboxRow(
                            rs.getLong("id"),
                            rs.getObject("tenant_id", UUID.class),
                            rs.getString("entity_type"),
                            rs.getObject("entity_id", UUID.class),
                            rs.getString("operation"),
                            rs.getString("payload"),
                            rs.getInt("attempts")
                    ),
                    batchSize
            );
            for (OutboxRow row : rows) {
                jdbc.update(
                        "UPDATE index_outbox SET status = 'PROCESSING' WHERE id = ?",
                        row.id()
                );
            }
            return rows;
        });

        if (claimed == null || claimed.isEmpty()) {
            return;
        }

        for (OutboxRow row : claimed) {
            try {
                applyRow(tenantId, row);
                markDone(tenantId, row.id());
            } catch (Exception e) {
                markRetryOrFailed(tenantId, row, e.getMessage());
            }
        }
    }

    private void applyRow(UUID tenantId, OutboxRow row) {
        switch (row.entityType()) {
            case "CHUNK" -> handleChunk(tenantId, row);
            case "DOCUMENT" -> handleDocument(tenantId, row);
            case "GRANT" -> handleGrant(tenantId, row);
            default -> throw new IllegalArgumentException("Unknown entity_type: " + row.entityType());
        }
    }

    private void handleChunk(UUID tenantId, OutboxRow row) {
        if ("DELETE".equals(row.operation()) || "REVOKE".equals(row.operation())) {
            deleteEsDoc(row.entityId().toString());
            return;
        }

        Map<String, Object> doc = tx.execute(status -> {
            setTenantSession(tenantId);
            List<Map<String, Object>> found = jdbc.query(
                    """
                    SELECT c.id, c.tenant_id, c.document_id, c.chunk_index, c.content,
                           c.dept, c.classification, c.allowed_roles, c.is_revoked,
                           c.embedding::text AS embedding_text
                    FROM chunks c
                    WHERE c.id = ?
                    """,
                    (rs, i) -> {
                        Array rolesArr = rs.getArray("allowed_roles");
                        List<String> roles = rolesArr == null
                                ? List.of()
                                : Arrays.asList((String[]) rolesArr.getArray());
                        Map<String, Object> m = new HashMap<>();
                        m.put("chunk_id", rs.getObject("id", UUID.class).toString());
                        m.put("tenant_id", rs.getObject("tenant_id", UUID.class).toString());
                        m.put("document_id", rs.getObject("document_id", UUID.class).toString());
                        m.put("chunk_index", rs.getInt("chunk_index"));
                        m.put("content", rs.getString("content"));
                        m.put("dept", rs.getString("dept"));
                        m.put("classification", rs.getInt("classification"));
                        m.put("allowed_roles", roles);
                        m.put("granted_user_ids", List.of());
                        m.put("is_revoked", rs.getBoolean("is_revoked"));
                        m.put("embedding", parseVector(rs.getString("embedding_text")));
                        return m;
                    },
                    row.entityId()
            );
            return found.isEmpty() ? null : found.getFirst();
        });

        if (doc == null || Boolean.TRUE.equals(doc.get("is_revoked"))) {
            deleteEsDoc(row.entityId().toString());
            return;
        }
        putEsDoc(row.entityId().toString(), doc);
    }

    private void handleDocument(UUID tenantId, OutboxRow row) {
        if ("DELETE".equals(row.operation()) || "REVOKE".equals(row.operation())) {
            deleteByQueryDocumentId(tenantId, row.entityId());
            return;
        }

        List<UUID> chunkIds = tx.execute(status -> {
            setTenantSession(tenantId);
            return jdbc.queryForList(
                    "SELECT id FROM chunks WHERE document_id = ?",
                    UUID.class,
                    row.entityId()
            );
        });
        if (chunkIds != null) {
            for (UUID chunkId : chunkIds) {
                handleChunk(tenantId, new OutboxRow(
                        row.id(), tenantId, "CHUNK", chunkId, "UPSERT", row.payload(), row.attempts()
                ));
            }
        }
    }

    private void handleGrant(UUID tenantId, OutboxRow row) {
        // Resolve the documentId from payload or doc_grants and refresh its granted_user_ids in ES
        String docIdStr = extractJsonField(row.payload(), "documentId");
        UUID docId = docIdStr != null ? UUID.fromString(docIdStr) : tx.execute(status -> {
            setTenantSession(tenantId);
            List<UUID> ids = jdbc.queryForList(
                    "SELECT document_id FROM doc_grants WHERE id = ?",
                    UUID.class,
                    row.entityId()
            );
            return ids.isEmpty() ? null : ids.getFirst();
        });
        if (docId == null) {
            return;
        }

        List<String> activeUsers = tx.execute(status -> {
            setTenantSession(tenantId);
            return jdbc.queryForList(
                    """
                    SELECT user_id::text FROM doc_grants
                    WHERE document_id = ? AND is_active = TRUE AND expires_at > NOW()
                    """,
                    String.class,
                    docId
            );
        });

        updateByQueryGrantedUsers(tenantId, docId, activeUsers == null ? List.of() : activeUsers);
    }

    private void setTenantSession(UUID tenantId) {
        jdbc.queryForObject("SELECT set_config('app.tenant_id', ?, true)", String.class, tenantId.toString());
        jdbc.queryForObject("SELECT set_config('app.role', 'ADMIN', true)", String.class);
    }

    private void putEsDoc(String chunkId, Map<String, Object> body) {
        sendJson("PUT", "/" + esIndex + "/_doc/" + chunkId, body);
    }

    private void deleteEsDoc(String chunkId) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(esUrl + "/" + esIndex + "/_doc/" + chunkId))
                    .timeout(Duration.ofSeconds(10))
                    .DELETE()
                    .build();
            HttpResponse<String> resp = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 404 && (resp.statusCode() < 200 || resp.statusCode() >= 300)) {
                throw new IllegalStateException("Elasticsearch DELETE failed with HTTP " + resp.statusCode() + ": " + resp.body());
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Elasticsearch DELETE failed for chunk " + chunkId, e);
        }
    }

    private void deleteByQueryDocumentId(UUID tenantId, UUID documentId) {
        Map<String, Object> query = Map.of(
                "query", Map.of(
                        "bool", Map.of(
                                "filter", List.of(
                                        Map.of("term", Map.of("tenant_id", tenantId.toString())),
                                        Map.of("term", Map.of("document_id", documentId.toString()))
                                )
                        )
                )
        );
        sendJson("POST", "/" + esIndex + "/_delete_by_query?conflicts=proceed", query);
    }

    private void updateByQueryGrantedUsers(UUID tenantId, UUID documentId, List<String> userIds) {
        Map<String, Object> body = Map.of(
                "script", Map.of(
                        "source", "ctx._source.granted_user_ids = params.users",
                        "params", Map.of("users", userIds)
                ),
                "query", Map.of(
                        "bool", Map.of(
                                "filter", List.of(
                                        Map.of("term", Map.of("tenant_id", tenantId.toString())),
                                        Map.of("term", Map.of("document_id", documentId.toString()))
                                )
                        )
                )
        );
        sendJson("POST", "/" + esIndex + "/_update_by_query?conflicts=proceed", body);
    }

    private void sendJson(String method, String path, Object body) {
        try {
            String json = mapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(esUrl + path))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(json))
                    .build();
            HttpResponse<String> resp = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("Elasticsearch returned HTTP " + resp.statusCode() + ": " + resp.body());
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Elasticsearch call failed: " + method + " " + path, e);
        }
    }

        private void markDone(UUID tenantId, long id) {
        tx.executeWithoutResult(status -> {
            setTenantSession(tenantId);
            jdbc.update(
                    """
                    UPDATE index_outbox
                    SET status = 'DONE', processed_at = NOW(), next_retry_at = NULL, last_error = NULL
                    WHERE id = ?
                    """,
                    id
            );
        });
    }

    private void markRetryOrFailed(UUID tenantId, OutboxRow row, String error) {
        int nextAttempts = row.attempts() + 1;
        // Never silently drop REVOKE/DELETE quickly during transient ES restarts
        boolean isSecurityCritical = "REVOKE".equals(row.operation()) || "DELETE".equals(row.operation());
        int limit = isSecurityCritical ? Math.max(maxAttempts, revokeMaxAttempts) : maxAttempts;
        String nextStatus = nextAttempts >= limit ? "FAILED" : "PENDING";

        // Exponential backoff: 5s, 10s, 20s, 40s, ... capped at maxBackoffSeconds
        long delaySeconds = Math.min(
                maxBackoffSeconds,
                baseBackoffSeconds * (1L << Math.min(nextAttempts - 1, 10))
        );
        String truncated = error == null ? "unknown error" : error.substring(0, Math.min(error.length(), 1000));

        tx.executeWithoutResult(status -> {
            setTenantSession(tenantId);
            if ("FAILED".equals(nextStatus)) {
                jdbc.update(
                        """
                        UPDATE index_outbox
                        SET status = 'FAILED', attempts = ?, next_retry_at = NULL, last_error = ?
                        WHERE id = ?
                        """,
                        nextAttempts, truncated, row.id()
                );
            } else {
                jdbc.update(
                        """
                        UPDATE index_outbox
                        SET status = 'PENDING',
                            attempts = ?,
                            next_retry_at = NOW() + make_interval(secs => ?),
                            last_error = ?
                        WHERE id = ?
                        """,
                        nextAttempts, (double) delaySeconds, truncated, row.id()
                );
            }
        });

        log.warn("Outbox row {} ({}) -> {} (attempt {}/{}, next retry in {}s): {}",
                row.id(), row.operation(), nextStatus, nextAttempts, limit,
                "FAILED".equals(nextStatus) ? 0 : delaySeconds, truncated);
    }

    private String extractJsonField(String json, String field) {
        try {
            JsonNode node = mapper.readTree(json).get(field);
            return node == null || node.isNull() ? null : node.asText();
        } catch (Exception e) {
            return null;
        }
    }

    private double[] parseVector(String vecText) {
        String inner = vecText.trim();
        if (inner.startsWith("[")) inner = inner.substring(1);
        if (inner.endsWith("]")) inner = inner.substring(0, inner.length() - 1);
        if (inner.isBlank()) return new double[0];
        String[] parts = inner.split(",");
        double[] out = new double[parts.length];
        for (int i = 0; i < parts.length; i++) {
            out[i] = Double.parseDouble(parts[i].trim());
        }
        return out;
    }

    record OutboxRow(
            long id,
            UUID tenantId,
            String entityType,
            UUID entityId,
            String operation,
            String payload,
            int attempts
    ) {}
}