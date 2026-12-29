package com.rag.v2.rls;

import com.rag.v2.security.TenantContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class RlsTransactionTemplateTest {

    private static final UUID TENANT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final UUID GRANT_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

    private JdbcTemplate jdbc;
    private PlatformTransactionManager txManager;
    private RlsTransactionTemplate template;

    @BeforeEach
    void setUp() {
        jdbc = mock(JdbcTemplate.class);
        txManager = mock(PlatformTransactionManager.class);
        TransactionStatus status = new SimpleTransactionStatus();
        when(txManager.getTransaction(any(TransactionDefinition.class))).thenReturn(status);
        template = new RlsTransactionTemplate(jdbc, txManager);
    }

    @Test
    void executeRejectsNullTenantContextFailClosed() {
        assertThrows(IllegalStateException.class, () -> template.execute(null, j -> "never"));
        verifyNoInteractions(jdbc, txManager);
    }

    @Test
    @SuppressWarnings("unchecked")
    void executeSetsLocalRoleAndAllSessionVariables() {
        TenantContext ctx = new TenantContext(TENANT_ID, USER_ID, "ADMIN", 2L, List.of(GRANT_ID));
        when(jdbc.queryForObject(anyString(), any(RowMapper.class), any(), any(), any(), any()))
                .thenReturn(null);

        String result = template.execute(ctx, j -> {
            assertEquals(jdbc, j);
            return "ok";
        });

        assertEquals("ok", result);
        verify(jdbc).execute("SET LOCAL ROLE rag_app");
        verify(jdbc).queryForObject(
                contains("set_config('app.tenant_id'"),
                any(RowMapper.class),
                eq(TENANT_ID.toString()),
                eq(USER_ID.toString()),
                eq("ADMIN"),
                eq(GRANT_ID.toString())
        );
        verify(txManager).commit(any(TransactionStatus.class));
    }

    @Test
    void executeForTenantLookupRejectsNullTenantIdFailClosed() {
        assertThrows(IllegalStateException.class, () -> template.executeForTenantLookup(null, j -> "never"));
        verifyNoInteractions(jdbc, txManager);
    }

    @Test
    @SuppressWarnings("unchecked")
    void executeForTenantLookupSetsLocalRoleAndTenantIdOnly() {
        when(jdbc.queryForObject(anyString(), any(RowMapper.class), any())).thenReturn(null);

        Integer result = template.executeForTenantLookup(TENANT_ID, j -> 42);

        assertEquals(42, result);
        verify(jdbc).execute("SET LOCAL ROLE rag_app");
        verify(jdbc).queryForObject(
                eq("SELECT set_config('app.tenant_id', ?, true)"),
                any(RowMapper.class),
                eq(TENANT_ID.toString())
        );
        verify(txManager).commit(any(TransactionStatus.class));
    }
}
