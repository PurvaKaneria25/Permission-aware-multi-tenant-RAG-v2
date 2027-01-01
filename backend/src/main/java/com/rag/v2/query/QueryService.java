package com.rag.v2.query;

import java.sql.Array;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.HmacRequestSigner;
import com.rag.v2.security.TenantContext;

@Service
public class QueryService {

    private static final int ANSWER_PREVIEW_MAX_LEN = 500;
    private static final String NO_AUTHORIZED_INFO_ANSWER =
            "I do not have enough authorized information to answer this question.";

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

        // 0. Check permission-aware semantic cache
        QueryDtos.FastApiCacheLookupResponse cached = callCacheLookup(ctx, req.question());
        if (cached != null && cached.hit()) {
            UUID queryId = UUID.randomUUID();
            long latencyMs = System.currentTimeMillis() - start;
            List<UUID> cachedDocIds = cached.cited_doc_ids() == null ? List.of() :
                    cached.cited_doc_ids().stream().map(UUID::fromString).toList();
            List<QueryDtos.AuthorizedChunk> cachedHits = cached.hits() == null ? List.of() : cached.hits();
            String cachedAnswer = cached.answer() == null ? NO_AUTHORIZED_INFO_ANSWER : cached.answer();

            saveQueryHistory(ctx, queryId, req.question(), cachedAnswer, cachedDocIds, 0, latencyMs, "CACHE_HIT");
            return new QueryDtos.QueryResponse(
                    queryId, req.question(), cachedAnswer, cachedDocIds, 0, cachedHits, 0, latencyMs, true
            );
        }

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

        List<QueryDtos.AuthorizedChunk> authorized = rls.execute(ctx, jdbc -> {
            if (candidateIds.isEmpty()) {
                return List.of();
            }
            return jdbc.query(con -> {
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
        });

        // 3. Generate grounded answer using ONLY RLS-verified chunks
        String answer;
        List<UUID> citedDocIds;
        int tokensUsed;

        if (authorized.isEmpty()) {
            answer = NO_AUTHORIZED_INFO_ANSWER;
            citedDocIds = List.of();
            tokensUsed = 0;
        } else {
            QueryDtos.FastApiGenerateResponse gen = callGenerate(ctx, req.question(), authorized);
            answer = (gen.answer() == null || gen.answer().isBlank())
                    ? NO_AUTHORIZED_INFO_ANSWER
                    : gen.answer();

            Set<UUID> allowedDocIds = authorized.stream()
                    .map(QueryDtos.AuthorizedChunk::documentId)
                    .collect(Collectors.toSet());

            // Defense-in-depth citation filter in Java too
            citedDocIds = gen.cited_doc_ids() == null ? List.of() : gen.cited_doc_ids().stream()
                    .map(UUID::fromString)
                    .filter(allowedDocIds::contains)
                    .distinct()
                    .toList();
            tokensUsed = Math.max(0, gen.tokens_used());

            callCacheStore(ctx, req.question(), answer, citedDocIds, authorized);
        }

        UUID queryId = UUID.randomUUID();
        long latencyMs = System.currentTimeMillis() - start;
        String preview = answer.length() > ANSWER_PREVIEW_MAX_LEN
                ? answer.substring(0, ANSWER_PREVIEW_MAX_LEN)
                : answer;

        // 4. Persist query history under RLS
        rls.execute(ctx, jdbc -> {
            jdbc.update(con -> {
                var ps = con.prepareStatement("""
                        INSERT INTO query_history
                            (id, tenant_id, user_id, question, answer_preview, cited_doc_ids, tokens_used, latency_ms, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED')
                        """);
                ps.setObject(1, queryId);
                ps.setObject(2, ctx.tenantId());
                ps.setObject(3, ctx.userId());
                ps.setString(4, req.question());
                ps.setString(5, preview);
                ps.setArray(6, con.createArrayOf("uuid", citedDocIds.toArray(UUID[]::new)));
                ps.setInt(7, tokensUsed);
                ps.setInt(8, (int) latencyMs);
                return ps;
            });
            return null;
        });

        int filteredOut = Math.max(0, candidates.size() - authorized.size());
        return new QueryDtos.QueryResponse(
                queryId,
                req.question(),
                answer,
                citedDocIds,
                tokensUsed,
                authorized,
                filteredOut,
                latencyMs,
                false
        );
    }

    public List<QueryDtos.QueryHistoryItem> getHistory(TenantContext ctx, int limit) {
        int safeLimit = Math.max(1, Math.min(limit, 100));
        // RLS query_history_policy automatically enforces:
        //   - regular users see only their own rows
        //   - ADMIN sees all rows in their tenant
        return rls.execute(ctx, jdbc -> jdbc.query(
                """
                SELECT id, user_id, asked_at, question, answer_preview,
                       cited_doc_ids, tokens_used, latency_ms, status
                FROM query_history
                ORDER BY asked_at DESC
                LIMIT ?
                """,
                (rs, i) -> {
                    Array arr = rs.getArray("cited_doc_ids");
                    List<UUID> docs = arr == null
                            ? List.of()
                            : Arrays.asList((UUID[]) arr.getArray());
                    return new QueryDtos.QueryHistoryItem(
                            rs.getObject("id", UUID.class),
                            rs.getObject("user_id", UUID.class),
                            rs.getObject("asked_at", OffsetDateTime.class),
                            rs.getString("question"),
                            rs.getString("answer_preview"),
                            docs,
                            rs.getInt("tokens_used"),
                            rs.getInt("latency_ms"),
                            rs.getString("status")
                    );
                },
                safeLimit
        ));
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

    private QueryDtos.FastApiGenerateResponse callGenerate(
            TenantContext ctx,
            String question,
            List<QueryDtos.AuthorizedChunk> chunks
    ) {
        try {
            List<Map<String, Object>> payloadChunks = chunks.stream()
                    .map(c -> Map.<String, Object>of(
                            "chunk_id", c.chunkId().toString(),
                            "document_id", c.documentId().toString(),
                            "chunk_index", c.chunkIndex(),
                            "content", c.content()
                    ))
                    .toList();

            String body = mapper.writeValueAsString(Map.of(
                    "question", question,
                    "chunks", payloadChunks
            ));
            ResponseEntity<String> resp = hmacSigner.postJson("/internal/generate", ctx, body);
            if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Generation service failed");
            }
            return mapper.readValue(resp.getBody(), QueryDtos.FastApiGenerateResponse.class);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to call /internal/generate", e);
        }
    }

        private void saveQueryHistory(
            TenantContext ctx, UUID queryId, String question, String answer,
            List<UUID> citedDocIds, int tokensUsed, long latencyMs, String status
    ) {
        String preview = answer.length() > ANSWER_PREVIEW_MAX_LEN
                ? answer.substring(0, ANSWER_PREVIEW_MAX_LEN)
                : answer;
        rls.execute(ctx, jdbc -> {
            jdbc.update(con -> {
                var ps = con.prepareStatement("""
                        INSERT INTO query_history
                            (id, tenant_id, user_id, question, answer_preview, cited_doc_ids, tokens_used, latency_ms, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """);
                ps.setObject(1, queryId);
                ps.setObject(2, ctx.tenantId());
                ps.setObject(3, ctx.userId());
                ps.setString(4, question);
                ps.setString(5, preview);
                ps.setArray(6, con.createArrayOf("uuid", citedDocIds.toArray(UUID[]::new)));
                ps.setInt(7, tokensUsed);
                ps.setInt(8, (int) latencyMs);
                ps.setString(9, status);
                return ps;
            });
            return null;
        });
    }

    private QueryDtos.FastApiCacheLookupResponse callCacheLookup(TenantContext ctx, String question) {
        try {
            String body = mapper.writeValueAsString(Map.of("question", question));
            ResponseEntity<String> resp = hmacSigner.postJson("/internal/cache/lookup", ctx, body);
            if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
                return null;
            }
            return mapper.readValue(resp.getBody(), QueryDtos.FastApiCacheLookupResponse.class);
        } catch (Exception e) {
            // Fail open to full RAG pipeline if cache is temporarily unavailable
            return null;
        }
    }

    private void callCacheStore(
            TenantContext ctx, String question, String answer,
            List<UUID> citedDocIds, List<QueryDtos.AuthorizedChunk> hits
    ) {
        try {
            String body = mapper.writeValueAsString(Map.of(
                    "question", question,
                    "answer", answer,
                    "cited_doc_ids", citedDocIds.stream().map(UUID::toString).toList(),
                    "hits", hits
            ));
            hmacSigner.postJson("/internal/cache/store", ctx, body);
        } catch (Exception ignored) {
            // Cache write failures must never break a valid query response
        }
    }
}