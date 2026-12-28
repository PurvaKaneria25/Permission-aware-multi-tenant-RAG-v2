package com.rag.v2.security;

import com.rag.v2.rls.RlsTransactionTemplate;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

@Component
public class TenantContextFilter extends OncePerRequestFilter {

    private final AuthTokenVerifier tokenVerifier;
    private final JwtTokenService jwtService;
    private final RlsTransactionTemplate rls;

    public TenantContextFilter(
            AuthTokenVerifier tokenVerifier,
            JwtTokenService jwtService,
            RlsTransactionTemplate rls
    ) {
        this.tokenVerifier = tokenVerifier;
        this.jwtService = jwtService;
        this.rls = rls;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.equals("/auth/login")
                || path.equals("/auth/refresh")
                || path.equals("/auth/register");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing Bearer token");
            return;
        }

        try {
            var verified = tokenVerifier.verifyAccessToken(header.substring(7).trim());

            // 1. Check instant revocation via auth_epoch in Redis
            long liveEpoch = jwtService.currentAuthEpoch(verified.userId());
            if (verified.authEpoch() != liveEpoch) {
                response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Token revoked");
                return;
            }

            // 2. Verify account_status == ENABLED + load active doc_grants inside RLS
            TenantContext baseCtx = new TenantContext(
                    verified.tenantId(), verified.userId(), verified.role(), verified.authEpoch(), List.of()
            );

            String accountStatus = rls.execute(baseCtx, jdbc -> jdbc.query(
                    "SELECT account_status FROM users WHERE id = ?",
                    rs -> rs.next() ? rs.getString("account_status") : null,
                    verified.userId()
            ));

            if (!"ENABLED".equals(accountStatus)) {
                response.sendError(HttpServletResponse.SC_FORBIDDEN, "Account is not enabled");
                return;
            }

            List<UUID> grantIds = rls.execute(baseCtx, jdbc -> jdbc.queryForList(
                    "SELECT document_id FROM doc_grants " +
                            "WHERE user_id = ? AND is_active = TRUE AND expires_at > NOW()",
                    UUID.class,
                    verified.userId()
            ));

            TenantContext fullCtx = new TenantContext(
                    verified.tenantId(), verified.userId(), verified.role(), verified.authEpoch(), grantIds
            );

            var auth = new UsernamePasswordAuthenticationToken(
                    fullCtx,
                    null,
                    List.of(new SimpleGrantedAuthority("ROLE_" + fullCtx.role()))
            );
            SecurityContextHolder.getContext().setAuthentication(auth);
            request.setAttribute("TENANT_CONTEXT", fullCtx);

            chain.doFilter(request, response);
        } catch (Exception e) {
            SecurityContextHolder.clearContext();
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized");
        }
    }
}