package com.rag.v2.ratelimit;

import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import com.rag.v2.security.TenantContext;

@Service
public class RateLimitService {

    private final StringRedisTemplate redis;
    private final int maxRequests;
    private final long windowSeconds;

    public RateLimitService(
            StringRedisTemplate redis,
            @Value("${app.rate-limit.query-max-requests:20}") int maxRequests,
            @Value("${app.rate-limit.query-window-seconds:60}") long windowSeconds
    ) {
        this.redis = redis;
        this.maxRequests = maxRequests;
        this.windowSeconds = windowSeconds;
    }

    public RateLimitResult checkQueryLimit(TenantContext ctx) {
        String key = "rl:query:" + ctx.tenantId() + ":" + ctx.userId();
        Long count = redis.opsForValue().increment(key);
        if (count != null && count == 1L) {
            redis.expire(key, Duration.ofSeconds(windowSeconds));
        }
        boolean allowed = count == null || count <= maxRequests;
        Long ttl = redis.getExpire(key);
        long retryAfter = (ttl == null || ttl < 1) ? windowSeconds : ttl;
        return new RateLimitResult(allowed, count == null ? 0 : count, maxRequests, retryAfter);
    }

    public record RateLimitResult(boolean allowed, long currentCount, int limit, long retryAfterSeconds) {}
}