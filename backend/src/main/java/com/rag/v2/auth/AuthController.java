package com.rag.v2.auth;

import com.rag.v2.security.HmacRequestSigner;
import com.rag.v2.security.TenantContext;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
public class AuthController {

    private final AuthService authService;
    private final HmacRequestSigner hmacSigner;

    public AuthController(AuthService authService, HmacRequestSigner hmacSigner) {
        this.authService = authService;
        this.hmacSigner = hmacSigner;
    }

    @PostMapping("/auth/login")
    public AuthDtos.TokenResponse login(@Valid @RequestBody AuthDtos.LoginRequest req) {
        return authService.login(req);
    }

    @PostMapping("/auth/refresh")
    public AuthDtos.TokenResponse refresh(@Valid @RequestBody AuthDtos.RefreshRequest req) {
        return authService.refresh(req);
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal TenantContext ctx) {
        authService.logout(ctx.userId());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/api/me")
    public Map<String, Object> me(@AuthenticationPrincipal TenantContext ctx) {
        return Map.of(
                "tenantId", ctx.tenantId(),
                "userId", ctx.userId(),
                "role", ctx.role(),
                "authEpoch", ctx.authEpoch(),
                "grantIds", ctx.grantIds()
        );
    }

    @PostMapping("/api/ai-whoami")
    public ResponseEntity<String> aiWhoAmI(@AuthenticationPrincipal TenantContext ctx) {
        return hmacSigner.postJson("/internal/whoami", ctx, "{}");
    }
}