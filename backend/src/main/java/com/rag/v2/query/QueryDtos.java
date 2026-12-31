package com.rag.v2.query;

import java.util.List;
import java.util.UUID;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

public final class QueryDtos {
    private QueryDtos() {}

    public record QueryRequest(
            @NotBlank String question,
            @Min(1) @Max(20) Integer topK
    ) {}

    public record AuthorizedChunk(
            UUID chunkId,
            UUID documentId,
            int chunkIndex,
            String content,
            double score
    ) {}

    public record QueryResponse(
            UUID queryId,
            String question,
            List<AuthorizedChunk> hits,
            int filteredOutCount,
            long latencyMs
    ) {}

    public record FastApiSearchHit(
            String chunk_id,
            String document_id,
            int chunk_index,
            String content,
            double score
    ) {}

    public record FastApiSearchResponse(
            String tenant_id,
            String query,
            List<FastApiSearchHit> hits
    ) {}
}