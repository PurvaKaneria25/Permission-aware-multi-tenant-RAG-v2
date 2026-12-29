package com.rag.v2.security;

import com.rag.v2.rls.RlsTransactionTemplate;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TenantContextFilterTest {

    private static final UUID TENANT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final UUID GRANT_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

    private AuthTokenVerifier verifier;
    private JwtTokenService jwtService;
    private RlsTransactionTemplate rls;
    private TenantContextFilter filter;
    private FilterChain chain;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        verifier = mock(AuthTokenVerifier.class);
        jwtService = mock(JwtTokenService.class);
        rls = mock(RlsTransactionTemplate.class);
        chain = mock(FilterChain.class);
        filter = new TenantContextFilter(verifier, jwtService, rls);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void skipsPublicAuthEndpointsOnly() {
        assertTrue(filter.shouldNotFilter(new MockHttpServletRequest("POST", "/auth/login")));
        assertTrue(filter.shouldNotFilter(new MockHttpServletRequest("POST", "/auth/refresh")));
        assertTrue(filter.shouldNotFilter(new MockHttpServletRequest("POST", "/auth/register")));
        assertFalse(filter.shouldNotFilter(new MockHttpServletRequest("GET", "/api/me")));
        assertFalse(filter.shouldNotFilter(new MockHttpServletRequest("POST", "/auth/logout")));
    }

    @Test
    void rejectsMissingOrNonBearerAuthorizationHeader() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/me");
        MockHttpServletResponse res = new MockHttpServletResponse();

        filter.doFilterInternal(req, res, chain);
        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, res.getStatus());
        verify(chain, never()).doFilter(any(), any());

        MockHttpServletRequest basicReq = new MockHttpServletRequest("GET", "/api/me");
        basicReq.addHeader("Authorization", "Basic abc");
        MockHttpServletResponse basicRes = new MockHttpServletResponse();

        filter.doFilterInternal(basicReq, basicRes, chain);
        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, basicRes.getStatus());
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    void rejectsRevokedTokenOnEpochMismatch() throws Exception {
        MockHttpServletRequest req = bearerRequest("tok");
        MockHttpServletResponse res = new MockHttpServletResponse();

        when(verifier.verifyAccessToken("tok"))
                .thenReturn(new AuthTokenVerifier.VerifiedToken(USER_ID, TENANT_ID, "USER", 1L, "jti-1"));
        when(jwtService.currentAuthEpoch(USER_ID)).thenReturn(2L);

        filter.doFilterInternal(req, res, chain);
        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, res.getStatus());
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void rejectsDisabledOrLockedAccount() throws Exception {
        MockHttpServletRequest req = bearerRequest("tok");
        MockHttpServletResponse res = new MockHttpServletResponse();

        when(verifier.verifyAccessToken("tok"))
                .thenReturn(new AuthTokenVerifier.VerifiedToken(USER_ID, TENANT_ID, "USER", 1L, "jti-1"));
        when(jwtService.currentAuthEpoch(USER_ID)).thenReturn(1L);
        when(rls.execute(any(TenantContext.class), any(Function.class))).thenReturn("LOCKED");

        filter.doFilterInternal(req, res, chain);
        assertEquals(HttpServletResponse.SC_FORBIDDEN, res.getStatus());
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void populatesTenantContextAndSecurityContextForValidRequest() throws Exception {
        MockHttpServletRequest req = bearerRequest("  tok  ");
        MockHttpServletResponse res = new MockHttpServletResponse();

        when(verifier.verifyAccessToken("tok"))
                .thenReturn(new AuthTokenVerifier.VerifiedToken(USER_ID, TENANT_ID, "ADMIN", 5L, "jti-1"));
        when(jwtService.currentAuthEpoch(USER_ID)).thenReturn(5L);
        when(rls.execute(any(TenantContext.class), any(Function.class)))
                .thenReturn("ENABLED")
                .thenReturn(List.of(GRANT_ID));

        filter.doFilterInternal(req, res, chain);

        verify(chain).doFilter(req, res);
        TenantContext ctx = (TenantContext) req.getAttribute("TENANT_CONTEXT");
        assertNotNull(ctx);
        assertEquals(TENANT_ID, ctx.tenantId());
        assertEquals(USER_ID, ctx.userId());
        assertEquals("ADMIN", ctx.role());
        assertEquals(5L, ctx.authEpoch());
        assertEquals(List.of(GRANT_ID), ctx.grantIds());

        var auth = SecurityContextHolder.getContext().getAuthentication();
        assertNotNull(auth);
        assertEquals(ctx, auth.getPrincipal());
        assertTrue(auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")));
    }

    @Test
    void clearsSecurityContextAndReturns401OnException() throws Exception {
        MockHttpServletRequest req = bearerRequest("bad");
        MockHttpServletResponse res = new MockHttpServletResponse();

        when(verifier.verifyAccessToken("bad")).thenThrow(new RuntimeException("boom"));

        filter.doFilterInternal(req, res, chain);
        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, res.getStatus());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(chain, never()).doFilter(any(), any());
    }

    private static MockHttpServletRequest bearerRequest(String token) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/me");
        req.addHeader("Authorization", "Bearer " + token);
        return req;
    }
}
