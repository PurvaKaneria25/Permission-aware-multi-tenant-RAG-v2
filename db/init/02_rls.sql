-- =============================================================================
-- Permission-Aware Multi-Tenant RAG v2
-- File: 02_rls.sql
-- Purpose: Fail-closed shared-table Row-Level Security (RLS) policies and
--          least-privilege application role (append-only audit_logs).
--
-- Session variables expected inside every transaction (via SET LOCAL):
--   app.tenant_id  -> UUID string of the verified tenant
--   app.user_id    -> UUID string of the verified user
--   app.role       -> ADMIN | EDITOR | EMPLOYEE | INTERN
--   app.grant_ids  -> Comma-separated UUID list of active doc_grants document IDs
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Least-Privilege Application Role
-- Note: Password is NOT hardcoded here; set/rotate it via environment or migration.
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_app') THEN
        CREATE ROLE rag_app NOLOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO rag_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants, users, documents, chunks, access_requests, doc_grants, query_history
TO rag_app;

-- Append-only permissions on audit_logs (NO UPDATE, NO DELETE)
GRANT SELECT, INSERT ON audit_logs TO rag_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO rag_app;

-- -----------------------------------------------------------------------------
-- 2. Fail-Closed Helper Functions
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_current_tenant_id()
RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '')::UUID;
$$;

CREATE OR REPLACE FUNCTION app_current_user_id()
RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.user_id', true), '')::UUID;
$$;

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS TEXT
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.role', true), '');
$$;

CREATE OR REPLACE FUNCTION app_current_grant_ids()
RETURNS UUID[]
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        string_to_array(NULLIF(current_setting('app.grant_ids', true), ''), ',')::UUID[],
        ARRAY[]::UUID[]
    );
$$;

-- -----------------------------------------------------------------------------
-- 3. Enable & Force RLS on Shared Tables
-- -----------------------------------------------------------------------------
ALTER TABLE users           ENABLE ROW LEVEL SECURITY;
ALTER TABLE users           FORCE ROW LEVEL SECURITY;

ALTER TABLE documents       ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents       FORCE ROW LEVEL SECURITY;

ALTER TABLE chunks          ENABLE ROW LEVEL SECURITY;
ALTER TABLE chunks          FORCE ROW LEVEL SECURITY;

ALTER TABLE access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_requests FORCE ROW LEVEL SECURITY;

ALTER TABLE doc_grants      ENABLE ROW LEVEL SECURITY;
ALTER TABLE doc_grants      FORCE ROW LEVEL SECURITY;

ALTER TABLE query_history   ENABLE ROW LEVEL SECURITY;
ALTER TABLE query_history   FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs      ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs      FORCE ROW LEVEL SECURITY;

-- -----------------------------------------------------------------------------
-- 4. RLS Policies (Strict Tenant Isolation + Fail Closed)
-- -----------------------------------------------------------------------------

-- users: tenant-scoped
DROP POLICY IF EXISTS users_tenant_isolation ON users;
CREATE POLICY users_tenant_isolation ON users
    FOR ALL TO rag_app
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

-- documents: tenant-scoped + (role allowed OR active temporary grant)
DROP POLICY IF EXISTS documents_read_policy ON documents;
CREATE POLICY documents_read_policy ON documents
    FOR SELECT TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND is_revoked = FALSE
        AND (
            app_current_role() = ANY(allowed_roles)
            OR id = ANY(app_current_grant_ids())
        )
    );

DROP POLICY IF EXISTS documents_write_policy ON documents;
CREATE POLICY documents_write_policy ON documents
    FOR ALL TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_role() IN ('ADMIN', 'EDITOR')
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_role() IN ('ADMIN', 'EDITOR')
    );

-- chunks: tenant-scoped + not revoked + (role allowed OR active temporary grant)
DROP POLICY IF EXISTS chunks_read_policy ON chunks;
CREATE POLICY chunks_read_policy ON chunks
    FOR SELECT TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND is_revoked = FALSE
        AND (
            app_current_role() = ANY(allowed_roles)
            OR document_id = ANY(app_current_grant_ids())
        )
    );

DROP POLICY IF EXISTS chunks_write_policy ON chunks;
CREATE POLICY chunks_write_policy ON chunks
    FOR ALL TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_role() IN ('ADMIN', 'EDITOR')
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_role() IN ('ADMIN', 'EDITOR')
    );

-- access_requests: requester sees own, ADMIN sees all in tenant
DROP POLICY IF EXISTS access_requests_policy ON access_requests;
CREATE POLICY access_requests_policy ON access_requests
    FOR ALL TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND (
            requester_id = app_current_user_id()
            OR app_current_role() = 'ADMIN'
        )
    )
    WITH CHECK (tenant_id = app_current_tenant_id());

-- doc_grants: user sees own grants, ADMIN manages all in tenant
DROP POLICY IF EXISTS doc_grants_policy ON doc_grants;
CREATE POLICY doc_grants_policy ON doc_grants
    FOR ALL TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND (
            user_id = app_current_user_id()
            OR app_current_role() = 'ADMIN'
        )
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_role() = 'ADMIN'
    );

-- query_history: user sees own history, ADMIN sees tenant-wide history
DROP POLICY IF EXISTS query_history_policy ON query_history;
CREATE POLICY query_history_policy ON query_history
    FOR ALL TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND (
            user_id = app_current_user_id()
            OR app_current_role() = 'ADMIN'
        )
    )
    WITH CHECK (tenant_id = app_current_tenant_id());

-- audit_logs: tenant-scoped, INSERT & SELECT only (enforced by GRANT above)
DROP POLICY IF EXISTS audit_logs_insert_policy ON audit_logs;
CREATE POLICY audit_logs_insert_policy ON audit_logs
    FOR INSERT TO rag_app
    WITH CHECK (tenant_id = app_current_tenant_id());

DROP POLICY IF EXISTS audit_logs_select_policy ON audit_logs;
CREATE POLICY audit_logs_select_policy ON audit_logs
    FOR SELECT TO rag_app
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_role() = 'ADMIN'
    );
