-- =============================================================================
-- Permission-Aware Multi-Tenant RAG v2
-- File: 01_schema.sql
-- Purpose: Core relational + pgvector schema (shared-table RLS architecture)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- -----------------------------------------------------------------------------
-- 1. Tenants
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(150) NOT NULL UNIQUE,
    is_active   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- -----------------------------------------------------------------------------
-- 2. Users
-- Note: Live presence (ACTIVE / IDLE / INACTIVE) is tracked in Redis via
--       UserStatusService. account_status controls login eligibility.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID         NOT NULL REFERENCES tenants(id),
    email           VARCHAR(255) NOT NULL,
    full_name       VARCHAR(150) NOT NULL,
    password_hash   TEXT         NOT NULL,
    role            VARCHAR(32)  NOT NULL CHECK (role IN ('ADMIN', 'EDITOR', 'EMPLOYEE', 'INTERN')),
    dept            VARCHAR(64)  NOT NULL DEFAULT 'GENERAL',
    clearance_level INTEGER      NOT NULL DEFAULT 1 CHECK (clearance_level BETWEEN 1 AND 5),
    account_status  VARCHAR(20)  NOT NULL DEFAULT 'ENABLED' CHECK (account_status IN ('ENABLED', 'DISABLED', 'LOCKED')),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, email)
);

CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users (tenant_id, email);

-- -----------------------------------------------------------------------------
-- 3. Documents (Shared-table RLS)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS documents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID         NOT NULL REFERENCES tenants(id),
    owner_id        UUID         NOT NULL REFERENCES users(id),
    title           VARCHAR(255) NOT NULL,
    filename        VARCHAR(255) NOT NULL,
    mime_type       VARCHAR(128) NOT NULL,
    dept            VARCHAR(64)  NOT NULL DEFAULT 'GENERAL',
    classification  INTEGER      NOT NULL DEFAULT 1 CHECK (classification BETWEEN 1 AND 5),
    allowed_roles   TEXT[]       NOT NULL DEFAULT ARRAY['ADMIN', 'EDITOR', 'EMPLOYEE'],
    version         INTEGER      NOT NULL DEFAULT 1,
    is_revoked      BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant ON documents (tenant_id);
CREATE INDEX IF NOT EXISTS idx_documents_tenant_dept ON documents (tenant_id, dept);

-- -----------------------------------------------------------------------------
-- 4. Chunks + pgvector Embeddings (Shared-table RLS)
-- Default embedding dimension: 1536 (adjust if using a different model)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chunks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID         NOT NULL REFERENCES tenants(id),
    document_id     UUID         NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    chunk_index     INTEGER      NOT NULL,
    content         TEXT         NOT NULL,
    embedding       vector(1536) NOT NULL,
    dept            VARCHAR(64)  NOT NULL DEFAULT 'GENERAL',
    classification  INTEGER      NOT NULL DEFAULT 1 CHECK (classification BETWEEN 1 AND 5),
    allowed_roles   TEXT[]       NOT NULL DEFAULT ARRAY['ADMIN', 'EDITOR', 'EMPLOYEE'],
    is_revoked      BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (document_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant_doc ON chunks (tenant_id, document_id);
CREATE INDEX IF NOT EXISTS idx_chunks_tenant_active ON chunks (tenant_id) WHERE is_revoked = FALSE;
CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw
    ON chunks USING hnsw (embedding vector_cosine_ops);

-- -----------------------------------------------------------------------------
-- 5. Access Requests (Intern -> Admin temporary access workflow)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS access_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID        NOT NULL REFERENCES tenants(id),
    document_id     UUID        NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    requester_id    UUID        NOT NULL REFERENCES users(id),
    reason          TEXT        NOT NULL,
    requested_hours INTEGER     NOT NULL CHECK (requested_hours > 0 AND requested_hours <= 720),
    status          VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewed_by     UUID        REFERENCES users(id),
    decision_note   TEXT,
    reviewed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_requests_tenant_status
    ON access_requests (tenant_id, status, created_at DESC);

-- -----------------------------------------------------------------------------
-- 6. Temporary Document Grants (ReBAC layer)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS doc_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID        NOT NULL REFERENCES tenants(id),
    document_id     UUID        NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id         UUID        NOT NULL REFERENCES users(id),
    granted_by      UUID        NOT NULL REFERENCES users(id),
    access_level    VARCHAR(16) NOT NULL DEFAULT 'READ' CHECK (access_level IN ('READ')),
    expires_at      TIMESTAMPTZ NOT NULL,
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_doc_grants_lookup
    ON doc_grants (tenant_id, user_id, document_id)
    WHERE is_active = TRUE;

-- -----------------------------------------------------------------------------
-- 7. Query History (Indexed by Date)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS query_history (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID        NOT NULL REFERENCES tenants(id),
    user_id         UUID        NOT NULL REFERENCES users(id),
    asked_date      DATE        NOT NULL DEFAULT CURRENT_DATE,
    asked_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    question        TEXT        NOT NULL,
    answer_preview  TEXT,
    cited_doc_ids   UUID[]      NOT NULL DEFAULT '{}',
    tokens_used     INTEGER     NOT NULL DEFAULT 0,
    latency_ms      INTEGER     NOT NULL DEFAULT 0,
    status          VARCHAR(24) NOT NULL DEFAULT 'COMPLETED'
);

CREATE INDEX IF NOT EXISTS idx_query_history_user_date
    ON query_history (tenant_id, user_id, asked_date DESC, asked_at DESC);

CREATE INDEX IF NOT EXISTS idx_query_history_tenant_date
    ON query_history (tenant_id, asked_date DESC, asked_at DESC);

-- -----------------------------------------------------------------------------
-- 8. Tamper-Evident Audit Logs (Append-Only SHA-256 Hash Chain)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id              BIGSERIAL   PRIMARY KEY,
    tenant_id       UUID        NOT NULL REFERENCES tenants(id),
    actor_id        UUID        REFERENCES users(id),
    event_type      VARCHAR(64) NOT NULL,
    payload_digest  CHAR(64)    NOT NULL,
    prev_hash       VARCHAR(64) NOT NULL,
    entry_hash      CHAR(64)    NOT NULL,
    ip_address      VARCHAR(45),
    user_agent      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_id
    ON audit_logs (tenant_id, id DESC);
