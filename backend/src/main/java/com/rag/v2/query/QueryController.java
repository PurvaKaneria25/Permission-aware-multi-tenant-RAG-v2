package com.rag.v2.query;

import java.util.List;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.rag.v2.security.TenantContext;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/query")
public class QueryController {

    private final QueryService queryService;

    public QueryController(QueryService queryService) {
        this.queryService = queryService;
    }

    @PostMapping
    public QueryDtos.QueryResponse query(
            @AuthenticationPrincipal TenantContext ctx,
            @Valid @RequestBody QueryDtos.QueryRequest req
    ) {
        return queryService.query(ctx, req);
    }

    @GetMapping("/history")
    public List<QueryDtos.QueryHistoryItem> history(
            @AuthenticationPrincipal TenantContext ctx,
            @RequestParam(defaultValue = "20") int limit
    ) {
        return queryService.getHistory(ctx, limit);
    }
}