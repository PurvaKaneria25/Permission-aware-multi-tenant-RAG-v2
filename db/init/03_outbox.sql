-- =============================================================================
-- Permission-Aware Multi-Tenant RAG v2
-- File: 03_outbox.sql
-- Purpose: Outbox table for fail-closed Postgres -> Elasticsearch sync (Sprint 4)
--          + auth_epoch column on users for durable epoch tracking if needed.
-- =============================================================================

CREATE TABLE IF NOT EXISTS index_outbox (
    id              BIGSERIAL    PRIMARY KEY,
    tenant_id       UUID         NOT NULL REFERENCES tenants(id),
    entity_type     VARCHAR(32)  NOT NULL CHECK (entity_type IN ('DOCUMENT', 'CHUNK', 'GRANT')),
    entity_id       UUID         NOT NULL,
    operation       VARCHAR(16)  NOT NULL CHECK (operation IN ('UPSERT', 'DELETE', 'REVOKE')),
    payload         JSONB        NOT NULL DEFAULT '{}'::jsonb,
    status          VARCHAR(16)  NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PROCESSING', 'DONE', 'FAILED')),
    attempts        INTEGER      NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    processed_at    TIMESTAMPTZ
);

ALTER TABLE index_outbox
    ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ;

DROP INDEX IF EXISTS idx_index_outbox_pending;
CREATE INDEX idx_index_outbox_pending
    ON index_outbox (status, next_retry_at, id)
    WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_index_outbox_tenant
    ON index_outbox (tenant_id, id DESC);

GRANT SELECT, INSERT, UPDATE ON index_outbox TO rag_app;
GRANT USAGE, SELECT ON SEQUENCE index_outbox_id_seq TO rag_app;

ALTER TABLE index_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE index_outbox FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS index_outbox_tenant_policy ON index_outbox;
CREATE POLICY index_outbox_tenant_policy ON index_outbox
    FOR ALL TO rag_app
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());