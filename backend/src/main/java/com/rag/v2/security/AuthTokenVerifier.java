package com.rag.v2.security;

import java.util.UUID;

public interface AuthTokenVerifier {
    record VerifiedToken(
            UUID userId,
            UUID tenantId,
            String role,
            long authEpoch,
            String jti
    ) {}

    VerifiedToken verifyAccessToken(String bearerToken);
}