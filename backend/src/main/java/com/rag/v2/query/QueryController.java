package com.rag.v2.query;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.rag.v2.ratelimit.RateLimitService;
import com.rag.v2.security.TenantContext;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/query")
public class QueryController {

    private final QueryService queryService;
    private final RateLimitService rateLimitService;

    public QueryController(QueryService queryService, RateLimitService rateLimitService) {
        this.queryService = queryService;
        this.rateLimitService = rateLimitService;
    }

    @PostMapping
    public ResponseEntity<QueryDtos.QueryResponse> query(
            @AuthenticationPrincipal TenantContext ctx,
            @Valid @RequestBody QueryDtos.QueryRequest req
    ) {
        RateLimitService.RateLimitResult limit = rateLimitService.checkQueryLimit(ctx);
        if (!limit.allowed()) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header("Retry-After", String.valueOf(limit.retryAfterSeconds()))
                    .header("X-RateLimit-Limit", String.valueOf(limit.limit()))
                    .build();
        }
        return ResponseEntity.ok()
                .header("X-RateLimit-Limit", String.valueOf(limit.limit()))
                .header("X-RateLimit-Remaining", String.valueOf(Math.max(0, limit.limit() - limit.currentCount())))
                .body(queryService.query(ctx, req));
    }

    @GetMapping("/history")
    public List<QueryDtos.QueryHistoryItem> history(
            @AuthenticationPrincipal TenantContext ctx,
            @RequestParam(defaultValue = "20") int limit
    ) {
        return queryService.getHistory(ctx, limit);
    }
}