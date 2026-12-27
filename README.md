# Permission-Aware Multi-Tenant RAG v2

PostgreSQL (`pgvector`) + Redis infrastructure and fail-closed Row-Level Security (RLS) database schema for a permission-aware, multi-tenant Retrieval-Augmented Generation (RAG) system.

> **Status:** Infrastructure & database schema foundation.

## Key Features

- **Strict Multi-Tenant Isolation:** Shared-table PostgreSQL **Row-Level Security (RLS)** enabled and `FORCE`d on all tenant-scoped tables.
- **Fail-Closed Access Control:** Missing or empty transaction-local session variables evaluate to `NULL` / empty array, denying access by default.
- **RBAC + Temporary ReBAC Grants:** Document and chunk reads require matching tenant, non-revoked status, and either an allowed role (`ADMIN`, `EDITOR`, `EMPLOYEE`, `INTERN`) or an active temporary grant in `doc_grants`.
- **Vector Search Ready:** `chunks` stores `vector(1536)` embeddings with a `pgvector` HNSW cosine index (`vector_cosine_ops`).
- **Least-Privilege App Role:** Defines `rag_app` (`NOLOGIN`) with no hardcoded password and **append-only** privileges (`SELECT`, `INSERT` only) on `audit_logs`.
- **Tamper-Evident Audit Logging:** `audit_logs` supports an append-only SHA-256 hash chain (`prev_hash`, `entry_hash`, `payload_digest`).
- **Localhost-Only Services:** `docker-compose.yml` binds PostgreSQL and Redis to `127.0.0.1` on an internal bridge network with health checks and persistent volumes.

## Repository Structure

```text
.
├── db/
│   └── init/
│       ├── 01_schema.sql   # Core relational + pgvector tables and indexes
│       └── 02_rls.sql      # Least-privilege rag_app role and fail-closed RLS policies
├── docker-compose.yml      # pgvector/pgvector:pg16 (host 5433) + redis/redis-stack-server:7.2.0-v11 (host 6379)
├── .env.example            # Required environment variables template
├── .gitignore              # Excludes .env, secrets, and local/build artifacts
└── README.md
```

## Database Schema

| Table | Purpose |
| :--- | :--- |
| `tenants` | Tenant registry and active status |
| `users` | Tenant-scoped users, roles, departments, clearance levels (`1–5`), and account status |
| `documents` | Document metadata, classification, `allowed_roles`, versioning, and revocation |
| `chunks` | Text chunks with `pgvector` `vector(1536)` embeddings and HNSW index |
| `access_requests` | Workflow for requesting temporary document access (up to 720 hours) |
| `doc_grants` | Active/expiring temporary `READ` grants (ReBAC layer) |
| `query_history` | Date-indexed RAG query history, cited documents, token usage, and latency |
| `audit_logs` | Append-only, hash-chained audit trail |

## Quick Start

### Prerequisites
- Docker and Docker Compose

### Setup & Run

```powershell
# 1. Create your local environment file from the template
Copy-Item .env.example .env

# 2. Edit .env and set strong values for:
#    POSTGRES_PASSWORD, REDIS_PASSWORD, INTERNAL_HMAC_SECRET

# 3. Start PostgreSQL (pgvector) and Redis
docker compose up -d

# 4. Verify container health
docker compose ps
```

> **Note:** Scripts inside `db/init/` run automatically only when the PostgreSQL volume (`pgdata`) is initialized for the first time.

## RLS Session Variables

Every transaction executed under the `rag_app` role must set transaction-local context using `SET LOCAL`:

```sql
BEGIN;
SET LOCAL app.tenant_id = '<tenant-uuid>';
SET LOCAL app.user_id   = '<user-uuid>';
SET LOCAL app.role      = 'INTERN';
SET LOCAL app.grant_ids = '<doc-uuid-1>,<doc-uuid-2>'; -- optional
-- run queries here
COMMIT;
```

If these variables are unset, RLS helper functions return `NULL` or an empty array and fail closed.

## Environment Variables

Copy [.env.example](.env.example) to `.env` and fill in strong values. **Never commit `.env`.**

| Variable | Description |
| :--- | :--- |
| `POSTGRES_DB` | Database name (default: `rag_v2`) |
| `POSTGRES_USER` | PostgreSQL superuser for container init (default: `postgres`) |
| `POSTGRES_PASSWORD` | Required password for PostgreSQL |
| `REDIS_PASSWORD` | Required password for Redis |
| `INTERNAL_HMAC_SECRET` | Shared secret for HMAC-signed internal service headers |
