package com.rag.v2.auth;

import com.rag.v2.rls.RlsTransactionTemplate;
import com.rag.v2.security.JwtTokenService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.UUID;

@Service
public class AuthService {

    private final JdbcTemplate jdbc;
    private final RlsTransactionTemplate rls;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtService;
    private final StringRedisTemplate redis;
    private final int maxFailedAttempts;
    private final long lockoutWindowSeconds;

    public AuthService(
            JdbcTemplate jdbc,
            RlsTransactionTemplate rls,
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtService,
            StringRedisTemplate redis,
            @Value("${app.auth.max-failed-attempts}") int maxFailedAttempts,
            @Value("${app.auth.lockout-window-seconds}") long lockoutWindowSeconds
    ) {
        this.jdbc = jdbc;
        this.rls = rls;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.redis = redis;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockoutWindowSeconds = lockoutWindowSeconds;
    }

    private record UserRow(UUID id, UUID tenantId, String passwordHash, String role, String accountStatus) {}

    public AuthDtos.TokenResponse login(AuthDtos.LoginRequest req) {
        // `tenants` does not have RLS, so resolve tenant_id first.
        UUID tenantId = jdbc.query(
                "SELECT id FROM tenants WHERE name = ? AND is_active = TRUE",
                rs -> rs.next() ? UUID.fromString(rs.getString("id")) : null,
                req.tenantName()
        );
        if (tenantId == null) {
            throw new BadCredentialsException("Invalid credentials");
        }

        UserRow user = rls.executeForTenantLookup(tenantId, tx -> tx.query(
                "SELECT id, tenant_id, password_hash, role, account_status " +
                        "FROM users WHERE email = ?",
                rs -> rs.next() ? new UserRow(
                        UUID.fromString(rs.getString("id")),
                        UUID.fromString(rs.getString("tenant_id")),
                        rs.getString("password_hash"),
                        rs.getString("role"),
                        rs.getString("account_status")
                ) : null,
                req.email()
        ));

        if (user == null || !"ENABLED".equals(user.accountStatus())) {
            throw new BadCredentialsException("Invalid credentials or account locked/disabled");
        }

        String failKey = "login_fail:" + user.id();
        if (!passwordEncoder.matches(req.password(), user.passwordHash())) {
            Long fails = redis.opsForValue().increment(failKey);
            redis.expire(failKey, Duration.ofSeconds(lockoutWindowSeconds));
            if (fails != null && fails >= maxFailedAttempts) {
                rls.executeForTenantLookup(tenantId, tx -> tx.update(
                        "UPDATE users SET account_status = 'LOCKED', updated_at = NOW() WHERE id = ?",
                        user.id()
                ));
                jwtService.bumpAuthEpoch(user.id());
            }
            throw new BadCredentialsException("Invalid credentials");
        }

        redis.delete(failKey);
        long epoch = jwtService.currentAuthEpoch(user.id());
        String familyId = UUID.randomUUID().toString();
        String access = jwtService.issueAccessToken(user.id(), user.tenantId(), user.role(), epoch);
        String refresh = jwtService.issueRefreshToken(user.tenantId(), user.id(), familyId);
        return new AuthDtos.TokenResponse(access, refresh, jwtService.getAccessTtlSeconds());
    }

    public AuthDtos.TokenResponse refresh(AuthDtos.RefreshRequest req) {
        var rec = jwtService.consumeRefreshToken(req.refreshToken());
        if (rec.reused()) {
            throw new BadCredentialsException("Refresh token reuse detected; session revoked");
        }

        UserRow user = rls.executeForTenantLookup(rec.tenantId(), tx -> tx.query(
                "SELECT id, tenant_id, password_hash, role, account_status FROM users WHERE id = ?",
                rs -> rs.next() ? new UserRow(
                        UUID.fromString(rs.getString("id")),
                        UUID.fromString(rs.getString("tenant_id")),
                        rs.getString("password_hash"),
                        rs.getString("role"),
                        rs.getString("account_status")
                ) : null,
                rec.userId()
        ));

        if (user == null || !"ENABLED".equals(user.accountStatus())) {
            jwtService.revokeFamily(rec.familyId());
            throw new BadCredentialsException("Account disabled or locked");
        }

        long epoch = jwtService.currentAuthEpoch(user.id());
        String access = jwtService.issueAccessToken(user.id(), user.tenantId(), user.role(), epoch);
        String nextRefresh = jwtService.issueRefreshToken(user.tenantId(), user.id(), rec.familyId());
        return new AuthDtos.TokenResponse(access, nextRefresh, jwtService.getAccessTtlSeconds());
    }

    public void logout(UUID userId) {
        jwtService.bumpAuthEpoch(userId);
    }
}