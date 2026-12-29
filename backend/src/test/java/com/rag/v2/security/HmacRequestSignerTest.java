package com.rag.v2.security;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class HmacRequestSignerTest {

    private static final String SECRET = "super-secret-hmac-key";
    private static final String BASE_URL = "http://ai-service.local";
    private static final UUID TENANT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final UUID GRANT_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

    @Test
    void rejectsNullOrBlankSecretFailClosed() {
        assertThrows(IllegalStateException.class, () -> new HmacRequestSigner(null, BASE_URL));
        assertThrows(IllegalStateException.class, () -> new HmacRequestSigner("", BASE_URL));
        assertThrows(IllegalStateException.class, () -> new HmacRequestSigner("   ", BASE_URL));
    }

    @Test
    void signsPostRequestWithRequiredHeadersAndValidCanonicalHmac() {
        HmacRequestSigner signer = new HmacRequestSigner(SECRET, BASE_URL);
        RestTemplate rt = (RestTemplate) ReflectionTestUtils.getField(signer, "restTemplate");
        assertNotNull(rt);
        MockRestServiceServer server = MockRestServiceServer.bindTo(rt).build();

        TenantContext ctx = new TenantContext(TENANT_ID, USER_ID, "ADMIN", 4L, List.of(GRANT_ID));
        String body = "{\"q\":\"hello\"}";

        server.expect(requestTo(BASE_URL + "/internal/whoami"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(header("Content-Type", MediaType.APPLICATION_JSON_VALUE))
                .andExpect(header("X-Tenant-Id", TENANT_ID.toString()))
                .andExpect(header("X-User-Id", USER_ID.toString()))
                .andExpect(header("X-Role", "ADMIN"))
                .andExpect(header("X-Grant-Ids", GRANT_ID.toString()))
                .andExpect(content().string(body))
                .andExpect(request -> {
                    String ts = request.getHeaders().getFirst("X-Timestamp");
                    String nonce = request.getHeaders().getFirst("X-Nonce");
                    String sig = request.getHeaders().getFirst("X-Signature");
                    assertNotNull(ts);
                    assertNotNull(nonce);
                    assertNotNull(sig);
                    assertTrue(Long.parseLong(ts) > 0);

                    String bodyHash = sha256Hex(body);
                    String canonical = String.join("|",
                            "POST", "/internal/whoami", ts, nonce,
                            TENANT_ID.toString(), USER_ID.toString(), "ADMIN",
                            GRANT_ID.toString(), bodyHash
                    );
                    assertEquals(hmacHex(SECRET, canonical), sig);
                })
                .andRespond(withSuccess("{\"ok\":true}", MediaType.APPLICATION_JSON));

        ResponseEntity<String> resp = signer.postJson("/internal/whoami", ctx, body);
        assertEquals("{\"ok\":true}", resp.getBody());
        server.verify();
    }

    private static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String hmacHex(String secret, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
