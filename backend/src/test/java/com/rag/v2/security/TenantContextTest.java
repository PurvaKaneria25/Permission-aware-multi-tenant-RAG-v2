package com.rag.v2.security;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TenantContextTest {

    private static final UUID TENANT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final UUID GRANT_1 = UUID.fromString("33333333-3333-3333-3333-333333333333");
    private static final UUID GRANT_2 = UUID.fromString("44444444-4444-4444-4444-444444444444");

    @Test
    void rejectsNullTenantId() {
        assertThrows(IllegalArgumentException.class,
                () -> new TenantContext(null, USER_ID, "USER", 1L, List.of()));
    }

    @Test
    void rejectsNullUserId() {
        assertThrows(IllegalArgumentException.class,
                () -> new TenantContext(TENANT_ID, null, "USER", 1L, List.of()));
    }

    @Test
    void rejectsNullOrBlankRole() {
        assertThrows(IllegalArgumentException.class,
                () -> new TenantContext(TENANT_ID, USER_ID, null, 1L, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new TenantContext(TENANT_ID, USER_ID, "", 1L, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new TenantContext(TENANT_ID, USER_ID, "   ", 1L, List.of()));
    }

    @Test
    void treatsNullGrantIdsAsEmptyImmutableList() {
        TenantContext ctx = new TenantContext(TENANT_ID, USER_ID, "ADMIN", 0L, null);
        assertTrue(ctx.grantIds().isEmpty());
        assertEquals("", ctx.grantIdsCsv());
        assertThrows(UnsupportedOperationException.class, () -> ctx.grantIds().add(GRANT_1));
    }

    @Test
    void defensivelyCopiesGrantIds() {
        List<UUID> mutable = new ArrayList<>(List.of(GRANT_1));
        TenantContext ctx = new TenantContext(TENANT_ID, USER_ID, "USER", 2L, mutable);
        mutable.add(GRANT_2);

        assertEquals(List.of(GRANT_1), ctx.grantIds());
        assertThrows(UnsupportedOperationException.class, () -> ctx.grantIds().add(GRANT_2));
    }

    @Test
    void formatsGrantIdsCsv() {
        TenantContext single = new TenantContext(TENANT_ID, USER_ID, "USER", 1L, List.of(GRANT_1));
        assertEquals(GRANT_1.toString(), single.grantIdsCsv());

        TenantContext multi = new TenantContext(TENANT_ID, USER_ID, "USER", 1L, List.of(GRANT_1, GRANT_2));
        assertEquals(GRANT_1 + "," + GRANT_2, multi.grantIdsCsv());
    }
}
