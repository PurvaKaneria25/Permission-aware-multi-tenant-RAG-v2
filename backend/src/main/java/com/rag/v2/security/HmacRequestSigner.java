package com.rag.v2.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class HmacRequestSigner {

    private final byte[] secret;
    private final String aiServiceUrl;
    private final RestTemplate restTemplate = new RestTemplate();

    public HmacRequestSigner(
            @Value("${app.internal.hmac-secret}") String secret,
            @Value("${app.internal.ai-service-url}") String aiServiceUrl
    ) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("INTERNAL_HMAC_SECRET must be set");
        }
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        this.aiServiceUrl = aiServiceUrl;
    }

    public ResponseEntity<String> postJson(String path, TenantContext ctx, String jsonBody) {
        String timestamp = String.valueOf(Instant.now().getEpochSecond());
        String nonce = UUID.randomUUID().toString();
        String bodyHash = sha256Hex(jsonBody);
        String canonical = String.join("|",
                "POST", path, timestamp, nonce,
                ctx.tenantId().toString(),
                ctx.userId().toString(),
                ctx.role(),
                ctx.grantIdsCsv(),
                bodyHash
        );
        String signature = hmacSha256Hex(canonical);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("X-Tenant-Id", ctx.tenantId().toString());
        headers.set("X-User-Id", ctx.userId().toString());
        headers.set("X-Role", ctx.role());
        headers.set("X-Grant-Ids", ctx.grantIdsCsv());
        headers.set("X-Timestamp", timestamp);
        headers.set("X-Nonce", nonce);
        headers.set("X-Signature", signature);
        String requestId = MDC.get("requestId");
        if (requestId != null && !requestId.isBlank()) {
            headers.set("X-Request-Id", requestId);
        }

        return restTemplate.exchange(
                aiServiceUrl + path,
                HttpMethod.POST,
                new HttpEntity<>(jsonBody, headers),
                String.class
        );
    }

    private String hmacSha256Hex(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC signing failed", e);
        }
    }

    private static String sha256Hex(String data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}