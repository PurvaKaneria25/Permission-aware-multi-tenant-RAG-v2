package com.rag.v2.outbox;

import com.rag.v2.security.TenantContext;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/admin/outbox")
public class OutboxAdminController {

    private final OutboxAdminService outboxAdminService;

    public OutboxAdminController(OutboxAdminService outboxAdminService) {
        this.outboxAdminService = outboxAdminService;
    }

    @GetMapping
    public List<OutboxAdminService.OutboxAdminRow> list(
            @AuthenticationPrincipal TenantContext ctx,
            @RequestParam(defaultValue = "FAILED") String status,
            @RequestParam(defaultValue = "50") int limit
    ) {
        return outboxAdminService.list(ctx, status, limit);
    }

    @PostMapping("/{id}/replay")
    public Map<String, Object> replayOne(
            @AuthenticationPrincipal TenantContext ctx,
            @PathVariable long id
    ) {
        return outboxAdminService.replayOne(ctx, id);
    }

    @PostMapping("/replay-failed")
    public Map<String, Object> replayAllFailed(@AuthenticationPrincipal TenantContext ctx) {
        return outboxAdminService.replayAllFailed(ctx);
    }
}
