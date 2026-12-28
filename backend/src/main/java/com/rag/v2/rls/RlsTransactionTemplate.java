package com.rag.v2.rls;

import com.rag.v2.security.TenantContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.function.Function;

@Component
public class RlsTransactionTemplate {

    private final JdbcTemplate jdbc;
    private final TransactionTemplate txTemplate;

    public RlsTransactionTemplate(JdbcTemplate jdbc, PlatformTransactionManager txManager) {
        this.jdbc = jdbc;
        this.txTemplate = new TransactionTemplate(txManager);
    }

    public <T> T execute(TenantContext ctx, Function<JdbcTemplate, T> work) {
        if (ctx == null) {
            throw new IllegalStateException("TenantContext is required for RLS transaction (fail-closed)");
        }
        return txTemplate.execute(status -> {
            jdbc.execute("SET LOCAL ROLE rag_app");
            jdbc.queryForObject(
                    "SELECT set_config('app.tenant_id', ?, true), " +
                            "       set_config('app.user_id',   ?, true), " +
                            "       set_config('app.role',      ?, true), " +
                            "       set_config('app.grant_ids', ?, true)",
                    (rs, rowNum) -> null,
                    ctx.tenantId().toString(),
                    ctx.userId().toString(),
                    ctx.role(),
                    ctx.grantIdsCsv()
            );
            return work.apply(jdbc);
        });
    }

    /**
     * Scoped ONLY for pre-auth login lookup on `users`, where only tenant_id is known.
     */
    public <T> T executeForTenantLookup(java.util.UUID tenantId, Function<JdbcTemplate, T> work) {
        if (tenantId == null) {
            throw new IllegalStateException("tenantId is required (fail-closed)");
        }
        return txTemplate.execute(status -> {
            jdbc.execute("SET LOCAL ROLE rag_app");
            jdbc.queryForObject(
                    "SELECT set_config('app.tenant_id', ?, true)",
                    (rs, rowNum) -> null,
                    tenantId.toString()
            );
            return work.apply(jdbc);
        });
    }
}