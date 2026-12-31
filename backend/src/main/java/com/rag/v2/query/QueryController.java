package com.rag.v2.query;

import com.rag.v2.security.TenantContext;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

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
}