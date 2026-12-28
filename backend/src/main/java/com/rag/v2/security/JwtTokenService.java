package com.rag.v2.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class JwtTokenService implements AuthTokenVerifier {

    private static final String EPOCH_KEY_PREFIX = "auth_epoch:";
    private static final String REFRESH_KEY_PREFIX = "refresh:";

    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String issuer;
    private final long accessTtlSeconds;
    private final long refreshTtlSeconds;
    private final StringRedisTemplate redis;
    private final SecureRandom random = new SecureRandom();

    public JwtTokenService(
            @Value("${app.jwt.private-key-path}") Resource privateKeyRes,
            @Value("${app.jwt.public-key-path}") Resource publicKeyRes,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.access-ttl-seconds}") long accessTtlSeconds,
            @Value("${app.jwt.refresh-ttl-seconds}") long refreshTtlSeconds,
            StringRedisTemplate redis
    ) throws Exception {
        this.privateKey = loadPrivateKey(privateKeyRes);
        this.publicKey = loadPublicKey(publicKeyRes);
        this.issuer = issuer;
        this.accessTtlSeconds = accessTtlSeconds;
        this.refreshTtlSeconds = refreshTtlSeconds;
        this.redis = redis;
    }

    public long currentAuthEpoch(UUID userId) {
        String val = redis.opsForValue().get(EPOCH_KEY_PREFIX + userId);
        return val == null ? 0L : Long.parseLong(val);
    }

    public long bumpAuthEpoch(UUID userId) {
        Long next = redis.opsForValue().increment(EPOCH_KEY_PREFIX + userId);
        return next == null ? 1L : next;
    }

    public String issueAccessToken(UUID userId, UUID tenantId, String role, long authEpoch) {
        try {
            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(issuer)
                    .subject(userId.toString())
                    .jwtID(UUID.randomUUID().toString())
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(accessTtlSeconds)))
                    .claim("tenant_id", tenantId.toString())
                    .claim("role", role)
                    .claim("auth_epoch", authEpoch)
                    .build();

            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
            jwt.sign(new RSASSASigner(privateKey));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign access JWT", e);
        }
    }

    /**
     * Generates an opaque refresh token and stores ONLY its SHA-256 hash in Redis.
     * Value format: "<tenantId>|<userId>|<familyId>|<state:ACTIVE|USED>"
     */
    public String issueRefreshToken(UUID tenantId, UUID userId, String familyId) {
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        String hash = sha256(token);
        String value = tenantId + "|" + userId + "|" + familyId + "|ACTIVE";
        redis.opsForValue().set(REFRESH_KEY_PREFIX + hash, value, Duration.ofSeconds(refreshTtlSeconds));
        redis.opsForSet().add("refresh_family:" + familyId, hash);
        redis.expire("refresh_family:" + familyId, Duration.ofSeconds(refreshTtlSeconds));
        return token;
    }

    public record RefreshRecord(UUID tenantId, UUID userId, String familyId, boolean reused, String hash) {}

    public RefreshRecord consumeRefreshToken(String rawRefreshToken) {
        String hash = sha256(rawRefreshToken);
        String key = REFRESH_KEY_PREFIX + hash;
        String stored = redis.opsForValue().get(key);
        if (stored == null) {
            throw new BadCredentialsException("Invalid or expired refresh token");
        }
        String[] parts = stored.split("\\|");
        UUID tenantId = UUID.fromString(parts[0]);
        UUID userId = UUID.fromString(parts[1]);
        String familyId = parts[2];
        boolean reused = "USED".equals(parts[3]);

        if (reused) {
            // Reuse detected: invalidate entire token family and bump user auth_epoch
            revokeFamily(familyId);
            bumpAuthEpoch(userId);
            return new RefreshRecord(tenantId, userId, familyId, true, hash);
        }

        // Mark this token as USED (keep briefly so replay is detected)
        redis.opsForValue().set(
                key,
                tenantId + "|" + userId + "|" + familyId + "|USED",
                Duration.ofSeconds(refreshTtlSeconds)
        );
        return new RefreshRecord(tenantId, userId, familyId, false, hash);
    }

    public void revokeFamily(String familyId) {
        var hashes = redis.opsForSet().members("refresh_family:" + familyId);
        if (hashes != null) {
            for (String h : hashes) {
                redis.delete(REFRESH_KEY_PREFIX + h);
            }
        }
        redis.delete("refresh_family:" + familyId);
    }

    @Override
    public VerifiedToken verifyAccessToken(String bearerToken) {
        try {
            SignedJWT jwt = SignedJWT.parse(bearerToken);
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new BadCredentialsException("Unsupported JWT algorithm");
            }
            if (!jwt.verify(new RSASSAVerifier(publicKey))) {
                throw new BadCredentialsException("Invalid JWT signature");
            }
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            if (!issuer.equals(c.getIssuer())) {
                throw new BadCredentialsException("Invalid JWT issuer");
            }
            Date exp = c.getExpirationTime();
            if (exp == null || exp.toInstant().isBefore(Instant.now())) {
                throw new BadCredentialsException("JWT expired");
            }
            String sub = c.getSubject();
            String tenantId = c.getStringClaim("tenant_id");
            String role = c.getStringClaim("role");
            Number epoch = (Number) c.getClaim("auth_epoch");
            String jti = c.getJWTID();

            if (sub == null || tenantId == null || role == null || epoch == null || jti == null) {
                throw new BadCredentialsException("JWT missing required claims");
            }
            return new VerifiedToken(
                    UUID.fromString(sub),
                    UUID.fromString(tenantId),
                    role,
                    epoch.longValue(),
                    jti
            );
        } catch (BadCredentialsException e) {
            throw e;
        } catch (Exception e) {
            throw new BadCredentialsException("Malformed JWT", e);
        }
    }

    public long getAccessTtlSeconds() {
        return accessTtlSeconds;
    }

    private static String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAPrivateKey loadPrivateKey(Resource res) throws Exception {
        String pem = new String(res.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(pem);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static RSAPublicKey loadPublicKey(Resource res) throws Exception {
        String pem = new String(res.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(pem);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }
}