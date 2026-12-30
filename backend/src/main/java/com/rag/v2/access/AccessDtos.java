package com.rag.v2.access;

import java.time.OffsetDateTime;
import java.util.UUID;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public final class AccessDtos {
    private AccessDtos() {}

    public record CreateAccessRequest(
            @NotNull UUID documentId,
            @NotBlank String reason,
            @Min(1) @Max(720) int requestedHours
    ) {}

    public record DecisionRequest(
            boolean approved,
            String decisionNote
    ) {}

    public record AccessRequestResponse(
            UUID id, UUID documentId, UUID requesterId, String reason,
            int requestedHours, String status, OffsetDateTime createdAt
    ) {}

    public record GrantResponse(
            UUID id, UUID documentId, UUID userId, UUID grantedBy,
            String accessLevel, OffsetDateTime expiresAt, boolean isActive
    ) {}
}