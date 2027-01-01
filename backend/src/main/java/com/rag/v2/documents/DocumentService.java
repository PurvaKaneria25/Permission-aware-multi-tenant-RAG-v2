package com.rag.v2.documents;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rag.v2.audit.AuditLogService;
import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.HmacRequestSigner;
import com.rag.v2.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.multipart.MultipartFile;

import java.sql.Array;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.Base64;

@Service
public class DocumentService {

    private final RlsTransactionTemplate rls;
    private final HmacRequestSigner hmacSigner;
    private final AuditLogService audit;
    private final ObjectMapper mapper;

    public DocumentService(
            RlsTransactionTemplate rls,
            HmacRequestSigner hmacSigner,
            AuditLogService audit,
            ObjectMapper mapper
    ) {
        this.rls = rls;
        this.hmacSigner = hmacSigner;
        this.audit = audit;
        this.mapper = mapper;
    }

    public DocumentDtos.DocumentResponse createDocument(
            TenantContext ctx,
            DocumentDtos.CreateDocumentRequest req
    ) {
        requireWriter(ctx);
        UUID docId = UUID.randomUUID();

        // 1. Chunk + embed outside the DB transaction so HTTP never holds locks
        DocumentDtos.IngestApiResponse ingested = callFastApiIngest(ctx, docId, req.content());

        // 2. Persist document, chunks, outbox events, and audit entry atomically under RLS
        return persistDocument(
                ctx,
                docId,
                req.title(),
                req.filename(),
                req.mimeType(),
                req.dept(),
                req.classification(),
                req.allowedRoles(),
                ingested
        );
    }

    private DocumentDtos.DocumentResponse persistDocument(
            TenantContext ctx,
            UUID docId,
            String title,
            String filename,
            String mimeType,
            String dept,
            int classification,
            List<String> allowedRoles,
            DocumentDtos.IngestApiResponse ingested
    ) {
        return rls.execute(ctx, jdbc -> {
            jdbc.update(con -> {
                var ps = con.prepareStatement("""
                        INSERT INTO documents
                            (id, tenant_id, owner_id, title, filename, mime_type, dept, classification, allowed_roles)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """);
                ps.setObject(1, docId);
                ps.setObject(2, ctx.tenantId());
                ps.setObject(3, ctx.userId());
                ps.setString(4, title);
                ps.setString(5, filename);
                ps.setString(6, mimeType);
                ps.setString(7, dept);
                ps.setInt(8, classification);
                Array rolesArr = con.createArrayOf("text", allowedRoles.toArray(String[]::new));
                ps.setArray(9, rolesArr);
                return ps;
            });

            for (DocumentDtos.IngestApiChunk chunk : ingested.chunks()) {
                UUID chunkId = UUID.randomUUID();
                String vecLiteral = toVectorLiteral(chunk.embedding());
                jdbc.update(con -> {
                    var ps = con.prepareStatement("""
                            INSERT INTO chunks
                                (id, tenant_id, document_id, chunk_index, content, embedding, dept, classification, allowed_roles)
                            VALUES (?, ?, ?, ?, ?, ?::vector, ?, ?, ?)
                            """);
                    ps.setObject(1, chunkId);
                    ps.setObject(2, ctx.tenantId());
                    ps.setObject(3, docId);
                    ps.setInt(4, chunk.chunk_index());
                    ps.setString(5, chunk.content());
                    ps.setString(6, vecLiteral);
                    ps.setString(7, dept);
                    ps.setInt(8, classification);
                    ps.setArray(9, con.createArrayOf("text", allowedRoles.toArray(String[]::new)));
                    return ps;
                });

                enqueueOutbox(jdbc, ctx.tenantId(), "CHUNK", chunkId, "UPSERT",
                        toJson(Map.of("documentId", docId.toString(), "chunkIndex", chunk.chunk_index())));
            }

            String docPayload = toJson(Map.of(
                    "documentId", docId.toString(),
                    "title", title,
                    "allowedRoles", allowedRoles,
                    "chunkCount", ingested.chunks().size()
            ));
            enqueueOutbox(jdbc, ctx.tenantId(), "DOCUMENT", docId, "UPSERT", docPayload);
            audit.append(jdbc, ctx, "DOCUMENT_CREATED", docPayload);

            return findDocumentById(jdbc, docId, ingested.chunks().size());
        });
    }

    public List<DocumentDtos.DocumentResponse> listDocuments(TenantContext ctx) {
        return rls.execute(ctx, jdbc -> jdbc.query(
                """
                SELECT d.id, d.tenant_id, d.owner_id, d.title, d.filename, d.mime_type,
                       d.dept, d.classification, d.allowed_roles, d.version, d.is_revoked,
                       d.created_at, d.updated_at,
                       (SELECT COUNT(*) FROM chunks c WHERE c.document_id = d.id AND c.is_revoked = FALSE) AS chunk_count
                FROM documents d
                ORDER BY d.created_at DESC
                """,
                (rs, i) -> mapDoc(rs)
        ));
    }

    public DocumentDtos.DocumentResponse getDocument(TenantContext ctx, UUID docId) {
        return rls.execute(ctx, jdbc -> {
            List<DocumentDtos.DocumentResponse> rows = jdbc.query(
                    """
                    SELECT d.id, d.tenant_id, d.owner_id, d.title, d.filename, d.mime_type,
                           d.dept, d.classification, d.allowed_roles, d.version, d.is_revoked,
                           d.created_at, d.updated_at,
                           (SELECT COUNT(*) FROM chunks c WHERE c.document_id = d.id AND c.is_revoked = FALSE) AS chunk_count
                    FROM documents d
                    WHERE d.id = ?
                    """,
                    (rs, i) -> mapDoc(rs),
                    docId
            );
            if (rows.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Document not found");
            }
            return rows.getFirst();
        });
    }

    public DocumentDtos.DocumentResponse revokeDocument(TenantContext ctx, UUID docId) {
        requireWriter(ctx);
        DocumentDtos.DocumentResponse resp = rls.execute(ctx, jdbc -> {
            int updated = jdbc.update(
                    "UPDATE documents SET is_revoked = TRUE, updated_at = NOW() WHERE id = ? AND is_revoked = FALSE",
                    docId
            );
            if (updated == 0) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Document not found or already revoked");
            }
            jdbc.update("UPDATE chunks SET is_revoked = TRUE WHERE document_id = ?", docId);

            String payload = toJson(Map.of("documentId", docId.toString(), "reason", "MANUAL_REVOKE"));
            enqueueOutbox(jdbc, ctx.tenantId(), "DOCUMENT", docId, "REVOKE", payload);
            audit.append(jdbc, ctx, "DOCUMENT_REVOKED", payload);

            return new DocumentDtos.DocumentResponse(
                    docId, ctx.tenantId(), ctx.userId(), null, null, null,
                    null, 0, List.of(), 0, true, 0, null, OffsetDateTime.now()
            );
        });
        invalidateCacheQuietly(ctx, "document", docId.toString());
        return resp;
    }

    private DocumentDtos.IngestApiResponse callFastApiIngest(TenantContext ctx, UUID docId, String content) {
        try {
            String body = mapper.writeValueAsString(Map.of(
                    "document_id", docId.toString(),
                    "content", content
            ));
            ResponseEntity<String> resp = hmacSigner.postJson("/internal/ingest", ctx, body);
            if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Ingestion service failed");
            }
            return mapper.readValue(resp.getBody(), DocumentDtos.IngestApiResponse.class);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to call /internal/ingest", e);
        }
    }

    private void enqueueOutbox(
            org.springframework.jdbc.core.JdbcTemplate jdbc,
            UUID tenantId, String entityType, UUID entityId, String operation, String jsonPayload
    ) {
        jdbc.update(
                """
                INSERT INTO index_outbox (tenant_id, entity_type, entity_id, operation, payload)
                VALUES (?, ?, ?, ?, ?::jsonb)
                """,
                tenantId, entityType, entityId, operation, jsonPayload
        );
    }

    private DocumentDtos.DocumentResponse findDocumentById(
            org.springframework.jdbc.core.JdbcTemplate jdbc, UUID docId, int chunkCount
    ) {
        return jdbc.queryForObject(
                """
                SELECT id, tenant_id, owner_id, title, filename, mime_type,
                       dept, classification, allowed_roles, version, is_revoked,
                       created_at, updated_at, ? AS chunk_count
                FROM documents WHERE id = ?
                """,
                (rs, i) -> mapDoc(rs),
                chunkCount, docId
        );
    }

    private DocumentDtos.DocumentResponse mapDoc(java.sql.ResultSet rs) throws java.sql.SQLException {
        Array sqlRoles = rs.getArray("allowed_roles");
        List<String> roles = sqlRoles == null ? List.of() : Arrays.asList((String[]) sqlRoles.getArray());
        return new DocumentDtos.DocumentResponse(
                rs.getObject("id", UUID.class),
                rs.getObject("tenant_id", UUID.class),
                rs.getObject("owner_id", UUID.class),
                rs.getString("title"),
                rs.getString("filename"),
                rs.getString("mime_type"),
                rs.getString("dept"),
                rs.getInt("classification"),
                roles,
                rs.getInt("version"),
                rs.getBoolean("is_revoked"),
                rs.getInt("chunk_count"),
                rs.getObject("created_at", OffsetDateTime.class),
                rs.getObject("updated_at", OffsetDateTime.class)
        );
    }

    private void requireWriter(TenantContext ctx) {
        if (!"ADMIN".equals(ctx.role()) && !"EDITOR".equals(ctx.role())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only ADMIN or EDITOR can modify documents");
        }
    }

    private String toVectorLiteral(List<Double> embedding) {
        return embedding.stream().map(String::valueOf).collect(Collectors.joining(",", "[", "]"));
    }

    private String toJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialization failed", e);
        }
    }

        private void invalidateCacheQuietly(TenantContext ctx, String scope, String documentId) {
        try {
            Map<String, Object> payload = documentId == null
                    ? Map.of("scope", scope)
                    : Map.of("scope", scope, "document_id", documentId);
            hmacSigner.postJson("/internal/cache/invalidate", ctx, mapper.writeValueAsString(payload));
        } catch (Exception ignored) {
            // Log warning in production
        }
    }

        public DocumentDtos.DocumentResponse uploadDocument(
            TenantContext ctx,
            MultipartFile file,
            String title,
            String dept,
            int classification,
            List<String> allowedRoles
    ) {
        requireWriter(ctx);
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Uploaded file must not be empty");
        }

        UUID docId = UUID.randomUUID();
        String filename = file.getOriginalFilename() == null ? "document.txt" : file.getOriginalFilename();
        String mimeType = file.getContentType() == null ? "application/octet-stream" : file.getContentType();

        DocumentDtos.IngestApiResponse ingested;
        try {
            String base64 = Base64.getEncoder().encodeToString(file.getBytes());
            String body = mapper.writeValueAsString(Map.of(
                    "document_id", docId.toString(),
                    "filename", filename,
                    "mime_type", mimeType,
                    "content_base64", base64
            ));
            ResponseEntity<String> resp = hmacSigner.postJson("/internal/ingest/file", ctx, body);
            if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "File ingestion service failed");
            }
            ingested = mapper.readValue(resp.getBody(), DocumentDtos.IngestApiResponse.class);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to call /internal/ingest/file", e);
        }

        return persistDocument(ctx, docId, title, filename, mimeType, dept, classification, allowedRoles, ingested);
    }
}