package com.rag.v2.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.security.authentication.BadCredentialsException;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class JwtTokenServiceTest {

    private static final String ISSUER = "rag-v2-test";
    private static final UUID TENANT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    private RSAPrivateKey privateKey;
    private RSAPublicKey publicKey;
    private StringRedisTemplate redis;
    private ValueOperations<String, String> valueOps;
    private SetOperations<String, String> setOps;
    private JwtTokenService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        this.privateKey = (RSAPrivateKey) kp.getPrivate();
        this.publicKey = (RSAPublicKey) kp.getPublic();

        this.redis = mock(StringRedisTemplate.class);
        this.valueOps = mock(ValueOperations.class);
        this.setOps = mock(SetOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(redis.opsForSet()).thenReturn(setOps);

        this.service = new JwtTokenService(
                toPemResource("PRIVATE KEY", privateKey.getEncoded()),
                toPemResource("PUBLIC KEY", publicKey.getEncoded()),
                ISSUER,
                300L,
                3600L,
                redis
        );
    }

    @Test
    void issuesAndVerifiesValidAccessToken() {
        String token = service.issueAccessToken(USER_ID, TENANT_ID, "ADMIN", 7L);
        AuthTokenVerifier.VerifiedToken verified = service.verifyAccessToken(token);

        assertEquals(USER_ID, verified.userId());
        assertEquals(TENANT_ID, verified.tenantId());
        assertEquals("ADMIN", verified.role());
        assertEquals(7L, verified.authEpoch());
        assertNotNull(verified.jti());
        assertEquals(300L, service.getAccessTtlSeconds());
    }

    @Test
    void rejectsMalformedToken() {
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken("not-a-jwt"));
    }

    @Test
    void rejectsUnsupportedAlgorithm() throws Exception {
        JWTClaimsSet claims = validClaimsBuilder().build();
        SignedJWT hsJwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        hsJwt.sign(new MACSigner("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8)));

        BadCredentialsException ex = assertThrows(BadCredentialsException.class,
                () -> service.verifyAccessToken(hsJwt.serialize()));
        assertTrue(ex.getMessage().contains("algorithm"));
    }

    @Test
    void rejectsTokenSignedWithDifferentKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        RSAPrivateKey otherPrivate = (RSAPrivateKey) kpg.generateKeyPair().getPrivate();

        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), validClaimsBuilder().build());
        jwt.sign(new RSASSASigner(otherPrivate));

        BadCredentialsException ex = assertThrows(BadCredentialsException.class,
                () -> service.verifyAccessToken(jwt.serialize()));
        assertTrue(ex.getMessage().contains("signature"));
    }

    @Test
    void rejectsInvalidIssuer() throws Exception {
        JWTClaimsSet claims = validClaimsBuilder().issuer("evil-issuer").build();
        BadCredentialsException ex = assertThrows(BadCredentialsException.class,
                () -> service.verifyAccessToken(sign(claims)));
        assertTrue(ex.getMessage().contains("issuer"));
    }

    @Test
    void rejectsExpiredToken() throws Exception {
        JWTClaimsSet claims = validClaimsBuilder()
                .expirationTime(Date.from(Instant.now().minusSeconds(10)))
                .build();
        BadCredentialsException ex = assertThrows(BadCredentialsException.class,
                () -> service.verifyAccessToken(sign(claims)));
        assertTrue(ex.getMessage().contains("expired"));
    }

    @Test
    void rejectsMissingRequiredClaims() throws Exception {
        JWTClaimsSet noTenant = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(USER_ID.toString())
                .jwtID(UUID.randomUUID().toString())
                .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                .claim("role", "USER")
                .claim("auth_epoch", 1L)
                .build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(noTenant)));

        JWTClaimsSet noRole = validClaimsBuilder().claim("role", null).build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(noRole)));

        JWTClaimsSet noEpoch = validClaimsBuilder().claim("auth_epoch", null).build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(noEpoch)));

        JWTClaimsSet noJti = validClaimsBuilder().jwtID(null).build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(noJti)));

        JWTClaimsSet noSub = validClaimsBuilder().subject(null).build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(noSub)));
    }

    @Test
    void rejectsTokenWithNullExpiration() throws Exception {
        JWTClaimsSet claims = validClaimsBuilder().expirationTime(null).build();
        assertThrows(BadCredentialsException.class, () -> service.verifyAccessToken(sign(claims)));
    }

    @Test
    void authEpochDefaultsToZeroAndIncrements() {
        when(valueOps.get("auth_epoch:" + USER_ID)).thenReturn(null);
        assertEquals(0L, service.currentAuthEpoch(USER_ID));

        when(valueOps.get("auth_epoch:" + USER_ID)).thenReturn("5");
        assertEquals(5L, service.currentAuthEpoch(USER_ID));

        when(valueOps.increment("auth_epoch:" + USER_ID)).thenReturn(6L);
        assertEquals(6L, service.bumpAuthEpoch(USER_ID));

        when(valueOps.increment("auth_epoch:" + USER_ID)).thenReturn(null);
        assertEquals(1L, service.bumpAuthEpoch(USER_ID));
    }

    @Test
    void issuesRefreshTokenStoringOnlySha256Hash() {
        String raw = service.issueRefreshToken(TENANT_ID, USER_ID, "fam-1");
        assertNotNull(raw);
        assertFalse(raw.isBlank());

        verify(valueOps).set(
                org.mockito.ArgumentMatchers.argThat(k -> k.startsWith("refresh:") && !k.contains(raw)),
                eq(TENANT_ID + "|" + USER_ID + "|fam-1|ACTIVE"),
                eq(Duration.ofSeconds(3600L))
        );
        verify(setOps).add(eq("refresh_family:fam-1"), anyString());
        verify(redis).expire(eq("refresh_family:fam-1"), eq(Duration.ofSeconds(3600L)));
    }

    @Test
    void consumeRefreshTokenMarksActiveTokenAsUsed() {
        when(valueOps.get(anyString())).thenReturn(TENANT_ID + "|" + USER_ID + "|fam-1|ACTIVE");

        JwtTokenService.RefreshRecord rec = service.consumeRefreshToken("raw-token");
        assertEquals(TENANT_ID, rec.tenantId());
        assertEquals(USER_ID, rec.userId());
        assertEquals("fam-1", rec.familyId());
        assertFalse(rec.reused());
        assertNotEquals("raw-token", rec.hash());

        verify(valueOps).set(
                eq("refresh:" + rec.hash()),
                eq(TENANT_ID + "|" + USER_ID + "|fam-1|USED"),
                eq(Duration.ofSeconds(3600L))
        );
    }

    @Test
    void consumeRefreshTokenRejectsUnknownToken() {
        when(valueOps.get(anyString())).thenReturn(null);
        assertThrows(BadCredentialsException.class, () -> service.consumeRefreshToken("missing"));
    }

    @Test
    void consumeRefreshTokenDetectsReuseAndRevokesFamilyAndBumpsEpoch() {
        when(valueOps.get(anyString())).thenReturn(TENANT_ID + "|" + USER_ID + "|fam-9|USED");
        when(setOps.members("refresh_family:fam-9")).thenReturn(Set.of("h1", "h2"));
        when(valueOps.increment("auth_epoch:" + USER_ID)).thenReturn(3L);

        JwtTokenService.RefreshRecord rec = service.consumeRefreshToken("replayed");
        assertTrue(rec.reused());
        verify(redis).delete("refresh:h1");
        verify(redis).delete("refresh:h2");
        verify(redis).delete("refresh_family:fam-9");
        verify(valueOps).increment("auth_epoch:" + USER_ID);
    }

    @Test
    void revokeFamilyHandlesNullMembers() {
        when(setOps.members("refresh_family:empty")).thenReturn(null);
        service.revokeFamily("empty");
        verify(redis).delete("refresh_family:empty");
    }

    private JWTClaimsSet.Builder validClaimsBuilder() {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(USER_ID.toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(60)))
                .claim("tenant_id", TENANT_ID.toString())
                .claim("role", "USER")
                .claim("auth_epoch", 1L);
    }

    private String sign(JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    private static ByteArrayResource toPemResource(String label, byte[] der) {
        String pem = "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der)
                + "\n-----END " + label + "-----\n";
        return new ByteArrayResource(pem.getBytes(StandardCharsets.UTF_8));
    }
}
