package com.rag.v2.documents;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;

public final class DocumentDtos {
    private DocumentDtos() {}

    public record CreateDocumentRequest(
            @NotBlank String title,
            @NotBlank String filename,
            @NotBlank String mimeType,
            @NotBlank String dept,
            @Min(1) @Max(5) int classification,
            @NotEmpty List<String> allowedRoles,
            @NotBlank String content
    ) {}

    public record UpdateDocumentRequest(
            @NotBlank String title,
            @NotBlank String dept,
            @Min(1) @Max(5) int classification,
            @NotEmpty List<String> allowedRoles
    ) {}

    public record DocumentResponse(
            UUID id,
            UUID tenantId,
            UUID ownerId,
            String title,
            String filename,
            String mimeType,
            String dept,
            int classification,
            List<String> allowedRoles,
            int version,
            boolean isRevoked,
            int chunkCount,
            OffsetDateTime createdAt,
            OffsetDateTime updatedAt
    ) {}

    public record IngestApiChunk(int chunk_index, String content, List<Double> embedding) {}
    public record IngestApiResponse(String document_id, String tenant_id, List<IngestApiChunk> chunks) {}
}