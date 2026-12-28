package com.rag.v2.security;

import java.util.List;
import java.util.UUID;

public record TenantContext(
        UUID tenantId,
        UUID userId,
        String role,
        long authEpoch,
        List<UUID> grantIds
) {
    public TenantContext {
        if (tenantId == null || userId == null || role == null || role.isBlank()) {
            throw new IllegalArgumentException("TenantContext requires tenantId, userId, and role");
        }
        grantIds = grantIds == null ? List.of() : List.copyOf(grantIds);
    }

    public String grantIdsCsv() {
        return grantIds.stream().
                map(UUID::toString).
                reduce((a, b) -> a + "," + b).
                orElse("");
    }
}