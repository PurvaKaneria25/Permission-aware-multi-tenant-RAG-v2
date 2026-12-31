package com.rag.v2.query;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.HmacRequestSigner;
import com.rag.v2.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.sql.Array;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class QueryService {

    private final RlsTransactionTemplate rls;
    private final HmacRequestSigner hmacSigner;
    private final ObjectMapper mapper;

    public QueryService(RlsTransactionTemplate rls, HmacRequestSigner hmacSigner, ObjectMapper mapper) {
        this.rls = rls;
        this.hmacSigner = hmacSigner;
        this.mapper = mapper;
    }

    public QueryDtos.QueryResponse query(TenantContext ctx, QueryDtos.QueryRequest req) {
        long start = System.currentTimeMillis();
        int topK = req.topK() == null ? 5 : req.topK();

        // 1. Call HMAC-protected FastAPI /internal/search
        QueryDtos.FastApiSearchResponse esResp = callSearch(ctx, req.question(), topK);
        List<QueryDtos.FastApiSearchHit> candidates = esResp.hits() == null ? List.of() : esResp.hits();

        // 2. Fail-closed re-check in Postgres under RLS
        Map<UUID, Double> scoreByChunk = new HashMap<>();
        List<UUID> candidateIds = new ArrayList<>();
        for (QueryDtos.FastApiSearchHit hit : candidates) {
            UUID chunkId = UUID.fromString(hit.chunk_id());
            candidateIds.add(chunkId);
            scoreByChunk.put(chunkId, hit.score());
        }

        UUID queryId = UUID.randomUUID();

        List<QueryDtos.AuthorizedChunk> authorized = rls.execute(ctx, jdbc -> {
            List<QueryDtos.AuthorizedChunk> verified = new ArrayList<>();
            if (!candidateIds.isEmpty()) {
                verified = jdbc.query(con -> {
                    var ps = con.prepareStatement("""
                            SELECT id, document_id, chunk_index, content
                            FROM chunks
                            WHERE id = ANY(?)
                              AND is_revoked = FALSE
                            """);
                    Array idArr = con.createArrayOf("uuid", candidateIds.toArray(UUID[]::new));
                    ps.setArray(1, idArr);
                    return ps;
                }, (rs, i) -> {
                    UUID cid = rs.getObject("id", UUID.class);
                    return new QueryDtos.AuthorizedChunk(
                            cid,
                            rs.getObject("document_id", UUID.class),
                            rs.getInt("chunk_index"),
                            rs.getString("content"),
                            scoreByChunk.getOrDefault(cid, 0.0)
                    );
                });
            }

            List<UUID> citedDocIds = verified.stream()
                    .map(QueryDtos.AuthorizedChunk::documentId)
                    .distinct()
                    .toList();

            jdbc.update(con -> {
                var ps = con.prepareStatement("""
                        INSERT INTO query_history
                            (id, tenant_id, user_id, question, cited_doc_ids, latency_ms, status)
                        VALUES (?, ?, ?, ?, ?, ?, 'COMPLETED')
                        """);
                ps.setObject(1, queryId);
                ps.setObject(2, ctx.tenantId());
                ps.setObject(3, ctx.userId());
                ps.setString(4, req.question());
                ps.setArray(5, con.createArrayOf("uuid", citedDocIds.toArray(UUID[]::new)));
                ps.setInt(6, (int) (System.currentTimeMillis() - start));
                return ps;
            });

            return verified;
        });

        int filteredOut = Math.max(0, candidates.size() - authorized.size());
        return new QueryDtos.QueryResponse(
                queryId,
                req.question(),
                authorized,
                filteredOut,
                System.currentTimeMillis() - start
        );
    }

    private QueryDtos.FastApiSearchResponse callSearch(TenantContext ctx, String question, int topK) {
        try {
            String body = mapper.writeValueAsString(Map.of(
                    "query", question,
                    "top_k", topK
            ));
            ResponseEntity<String> resp = hmacSigner.postJson("/internal/search", ctx, body);
            if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Search service failed");
            }
            return mapper.readValue(resp.getBody(), QueryDtos.FastApiSearchResponse.class);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to call /internal/search", e);
        }
    }
}