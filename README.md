# Permission-Aware Multi-Tenant RAG v2

An enterprise-grade, permission-aware, multi-tenant **Retrieval-Augmented Generation (RAG)** system with defense-in-depth security across every layer: **RS256 JWT authentication**, **HMAC-signed internal service calls**, **forced fail-closed PostgreSQL Row-Level Security (RLS)**, **RBAC + expiring ReBAC document grants**, **ACL-aware Elasticsearch retrieval with RLS re-verification**, **permission-scoped Redis semantic caching**, **prompt-injection-hardened LLM generation**, and **append-only SHA-256 hash-chained audit logs**.

---

## Architecture Overview

```mermaid
flowchart LR
    Client["Client"] -->|"Bearer RS256 JWT"| GW["Spring Boot Gateway\n(:8080)"]
    GW -->|"Rate Limit & Auth State"| Redis["Redis Stack\n(:6379)"]
    GW -->|"SET LOCAL RLS Context"| PG[("PostgreSQL + pgvector\n(:5433)")]
    GW -->|"HMAC-SHA256 Signed\n/internal/*"| AI["FastAPI AI Service\n(:8000)"]
    AI -->|"Semantic Cache"| Redis
    AI -->|"ACL-Filtered Search"| ES[("Elasticsearch 8.15\n(:9200)")]
    AI -->|"Embeddings & Generation"| Gemini["Gemini API"]
    GW -->|"OutboxSyncWorker\n(Backoff + Replay)"| ES
```

### Defense-in-Depth Query Flow
1. **Authentication & Context Binding:** Client presents an `RS256` JWT to the Spring Boot Gateway (`TenantContextFilter`). The gateway validates the token, auth epoch, and active user status via Redis.
2. **Rate Limiting:** `RateLimitService` enforces per-user query limits (`429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers).
3. **Permission-Scoped Semantic Cache:** Calls FastAPI `/internal/cache/lookup` scoped by `(tenant_id, role, grant_ids)`.
4. **ACL-Aware Candidate Retrieval:** Calls FastAPI `/internal/search` against Elasticsearch (`rag_v2_chunks`) filtered by tenant, non-revoked status, `allowed_roles`, and active `grant_ids`.
5. **Fail-Closed RLS Re-Check:** Before sending any chunk to the LLM, Spring Boot re-verifies every candidate chunk inside PostgreSQL under the least-privilege `rag_app` role with `SET LOCAL` session variables.
6. **Grounded Generation:** Calls FastAPI `/internal/generate` (Gemini). Untrusted chunk content is wrapped in XML tags with closing-tag neutralization, and output `cited_doc_ids` are whitelisted server-side against the RLS-verified chunks.
7. **History & Audit:** Query results, citations, token usage, and latency are persisted to `query_history` (RLS-scoped), and security-relevant events are appended to the hash-chained `audit_logs`.

---

## Key Features

- **Strict Multi-Tenant Isolation:** Shared-table PostgreSQL **Row-Level Security (RLS)** enabled and `FORCE`d on all tenant-scoped tables. Missing session variables return `NULL` / empty array and fail closed.
- **RBAC + Temporary ReBAC Grants:** Supports `ADMIN`, `EDITOR`, `EMPLOYEE`, and `INTERN` roles plus time-bound `READ` grants via an access-request approval workflow.
- **Document Ingestion Pipeline:** Supports JSON text ingestion and multipart file uploads (`.pdf`, `.docx`, text) up to 10 MB, chunked with configurable size/overlap and embedded via either `gemini` (`gemini-embedding-001`, 1536-dim) or `deterministic` (offline/CI) providers.
- **Transactional Outbox & Admin Replay:** `OutboxSyncWorker` syncs Postgres document/chunk mutations and revocations to Elasticsearch with `FOR UPDATE SKIP LOCKED`, exponential backoff (`next_retry_at`), higher retry budgets for security-critical `REVOKE`/`DELETE` operations, and admin replay endpoints.
- **Tamper-Evident Audit Logs:** `audit_logs` grants `SELECT`/`INSERT` only to `rag_app` and links entries in a SHA-256 hash chain (`prev_hash`, `entry_hash`, `payload_digest`) verifiable via `GET /api/audit/verify`.
- **Semantic Caching with Invalidation:** Redis Stack-backed semantic cache partitioned by tenant/role/grants with document-level and tenant-level invalidation endpoints.
- **Observability:** End-to-end `X-Request-Id` propagation across Spring Boot and FastAPI, plus Spring Boot Actuator endpoints (`health`, `info`, `metrics`).
- **Automated Security Testing & CI/CD:** ArchUnit architecture tests, PITest mutation testing (`security.*` & `rls.*`, 80% threshold), FastAPI `pytest` + coverage, `mutmut` configuration, and GitHub Actions workflows.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **API Gateway / Backend** | Java 25, Spring Boot 3.5.16, Spring Security, Spring JDBC, Nimbus JOSE+JWT, Actuator |
| **AI Service** | Python, FastAPI 0.115.5, Uvicorn, `google-genai`, `pypdf`, `python-docx`, `httpx` |
| **Primary Database** | PostgreSQL 16 + `pgvector` (HNSW cosine index) |
| **Cache & Rate Limiting** | Redis Stack 7.2 (`redis/redis-stack-server:7.2.0-v11`) |
| **Search Index** | Elasticsearch 8.15.3 (single-node local setup) |
| **Testing & Guardrails** | JUnit 5, ArchUnit 1.5.1, PITest 1.31.1, `pytest`, `mutmut` |
| **Containerization & CI** | Docker Compose, GitHub Actions (`.github/workflows/ci.yml`, `cd.yml`) |

---

## Repository Structure

```text
.
├── .github/workflows/
│   ├── ci.yml                 # Automated backend & AI service tests
│   └── cd.yml                 # Continuous delivery workflow
├── ai-service/
│   ├── app/
│   │   ├── cache/             # Permission-scoped Redis semantic cache (/internal/cache/*)
│   │   ├── generation/        # Prompt-injection-hardened Gemini generation (/internal/generate)
│   │   ├── ingestion/         # PDF/DOCX/text parsing, chunking, embeddings (/internal/ingest*)
│   │   ├── search/            # ACL-aware Elasticsearch bootstrap & search (/internal/search)
│   │   ├── security/          # HMAC-SHA256 verification middleware & TenantContext
│   │   └── main.py            # FastAPI entrypoint, request-id middleware, /health, /internal/whoami
│   ├── tests/                 # HMAC middleware & Sprint 5 unit tests
│   ├── pyproject.toml         # Tooling & mutmut configuration
│   └── requirements.txt
├── backend/
│   ├── src/main/java/com/rag/v2/
│   │   ├── access/            # Access requests, temporary doc_grants, audit verification
│   │   ├── audit/             # Append-only SHA-256 hash-chained AuditLogService
│   │   ├── auth/              # RS256 JWT login, refresh, logout, /api/me, /api/ai-whoami
│   │   ├── documents/         # RLS-isolated document CRUD, multipart upload, revocation
│   │   ├── observability/     # RequestIdFilter
│   │   ├── outbox/            # OutboxSyncWorker (backoff) & OutboxAdmin replay API
│   │   ├── query/             # RAG QueryService, RLS re-check, query history
│   │   ├── ratelimit/         # Redis-backed RateLimitService
│   │   ├── rls/               # RlsTransactionTemplate (SET LOCAL wrapper)
│   │   └── security/          # SecurityConfig, JwtTokenService, HmacRequestSigner, TenantContextFilter
│   ├── src/main/resources/application.yml
│   ├── src/test/java/         # ArchUnit & security unit tests
│   └── pom.xml
├── db/init/
│   ├── 01_schema.sql          # Core relational + pgvector schema & indexes
│   ├── 02_rls.sql             # Least-privilege rag_app role & fail-closed RLS policies
│   └── 03_outbox.sql          # Transactional index_outbox table & backoff index
├── scripts/
│   ├── seed_dev_data.sql      # Local development seed data
│   └── verify-security.ps1    # Local runner for tests, ArchUnit, PITest, pytest, mutmut
├── docker-compose.yml         # PostgreSQL (5433), Redis Stack (6379), Elasticsearch (9200)
├── .env.example               # Environment variable template
└── README.md
```

---

## Database Schema

| Table | Purpose |
| :--- | :--- |
| `tenants` | Tenant registry and active status |
| `users` | Tenant-scoped users, roles, departments, clearance levels (`1–5`), and account status |
| `documents` | Document metadata, classification, `allowed_roles`, versioning, and revocation |
| `chunks` | Text chunks with `pgvector` `vector(1536)` embeddings and HNSW index |
| `access_requests` | Workflow for requesting temporary document access (up to 720 hours) |
| `doc_grants` | Active/expiring temporary `READ` grants (ReBAC layer) |
| `query_history` | Date-indexed RAG query history, answer previews, cited documents, tokens, and latency |
| `audit_logs` | Append-only, SHA-256 hash-chained audit trail |
| `index_outbox` | Transactional outbox for Postgres → Elasticsearch sync with `next_retry_at` backoff |

### RLS Session Variables

Every transaction under `rag_app` executes with transaction-local context set by `RlsTransactionTemplate`:

```sql
BEGIN;
SET LOCAL app.tenant_id = '<tenant-uuid>';
SET LOCAL app.user_id   = '<user-uuid>';
SET LOCAL app.role      = 'INTERN';
SET LOCAL app.grant_ids = '<doc-uuid-1>,<doc-uuid-2>'; -- optional
-- run queries here
COMMIT;
```

---

## Quick Start

### Prerequisites
- **Docker** and **Docker Compose**
- **Java 25** and **Maven** (for `backend/`)
- **Python 3.12+** (for `ai-service/`)
- A **Gemini API key** (or set `EMBEDDING_PROVIDER=deterministic` for offline testing)

### 1. Configure Environment

```powershell
Copy-Item .env.example .env
# Edit .env with strong passwords, INTERNAL_HMAC_SECRET, and GEMINI_API_KEY
```

### 2. Start Infrastructure Services

```powershell
docker compose up -d
docker compose ps
```

Services bind strictly to `127.0.0.1`:
- **PostgreSQL (`pgvector:pg16`):** `127.0.0.1:5433`
- **Redis Stack (`7.2.0-v11`):** `127.0.0.1:6379`
- **Elasticsearch (`8.15.3`):** `127.0.0.1:9200`

> **Note:** SQL scripts in `db/init/` run automatically only when the PostgreSQL volume is initialized for the first time.

### 3. Run the FastAPI AI Service (`:8000`)

```powershell
cd ai-service
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 4. Run the Spring Boot Gateway (`:8080`)

Ensure your RSA key pair exists at `backend/src/main/resources/keys/{private.pem,public.pem}` (not committed to Git) and the `rag_app_login` database user is configured, then run:

```powershell
cd backend
mvn spring-boot:run
```

---

## API Reference

### Spring Boot Gateway (`:8080`)

| Group | Method | Endpoint | Description |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST` | `/auth/login` | Authenticate and issue RS256 access/refresh tokens |
| | `POST` | `/auth/refresh` | Rotate tokens using a refresh token |
| | `POST` | `/auth/logout` | Invalidate current session / auth epoch |
| | `GET` | `/api/me` | Return verified `TenantContext` |
| | `POST` | `/api/ai-whoami` | Verify HMAC-signed gateway → AI service identity propagation |
| **Documents** | `POST` | `/api/documents` | Create document from JSON text |
| | `POST` | `/api/documents/upload` | Multipart upload (`.pdf`, `.docx`, text, max 10 MB) |
| | `GET` | `/api/documents` | List authorized documents (RLS-filtered) |
| | `GET` | `/api/documents/{id}` | Fetch a single authorized document |
| | `POST` | `/api/documents/{id}/revoke` | Revoke document and enqueue outbox `REVOKE` |
| **Access & Audit** | `POST` | `/api/access-requests` | Request temporary access to a document |
| | `POST` | `/api/access-requests/{id}/decision` | Admin approve/reject request (creates `doc_grants`) |
| | `POST` | `/api/grants/{grantId}/revoke` | Revoke an active temporary grant |
| | `GET` | `/api/audit/verify` | Verify SHA-256 hash chain integrity of `audit_logs` |
| **Query** | `POST` | `/api/query` | Rate-limited RAG query (cache → search → RLS re-check → generate) |
| | `GET` | `/api/query/history` | RLS-scoped query history (own rows, or tenant-wide for `ADMIN`) |
| **Outbox Admin** | `GET` | `/api/admin/outbox` | List outbox rows by status (default: `FAILED`) |
| | `POST` | `/api/admin/outbox/{id}/replay` | Replay a single failed outbox event |
| | `POST` | `/api/admin/outbox/replay-failed` | Replay all failed outbox events |
| **Actuator** | `GET` | `/actuator/health`, `/info`, `/metrics` | Service health and metrics |

### FastAPI AI Service (`:8000`)

All `/internal/*` endpoints require valid **HMAC-SHA256** signed headers from the gateway.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Health check |
| `POST` | `/internal/whoami` | Echo verified HMAC tenant context |
| `POST` | `/internal/ingest` | Chunk and embed raw text (`ADMIN`/`EDITOR`) |
| `POST` | `/internal/ingest/file` | Parse base64 PDF/DOCX/text, chunk, and embed (`ADMIN`/`EDITOR`) |
| `POST` | `/internal/search` | ACL-aware Elasticsearch search |
| `POST` | `/internal/generate` | Prompt-injection-hardened Gemini answer generation with citation whitelisting |
| `POST` | `/internal/cache/lookup` | Permission-scoped semantic cache lookup |
| `POST` | `/internal/cache/store` | Store answer and citations in semantic cache |
| `POST` | `/internal/cache/invalidate` | Invalidate cache by `document_id` or `tenant` |

---

## Environment Variables

Copy [.env.example](.env.example) to `.env`. **Never commit `.env`.**

| Variable | Default / Example | Description |
| :--- | :--- | :--- |
| `POSTGRES_DB` | `rag_v2` | PostgreSQL database name |
| `POSTGRES_USER` | `postgres` | PostgreSQL superuser for container init |
| `POSTGRES_PASSWORD` | *(required)* | PostgreSQL password |
| `RAG_APP_DB_USER` | `rag_app_login` | Least-privilege app DB user for Spring Boot |
| `RAG_APP_DB_PASSWORD` | *(required in prod)* | Password for `rag_app_login` |
| `REDIS_PASSWORD` | *(required)* | Redis Stack password |
| `INTERNAL_HMAC_SECRET` | *(required)* | Shared secret for HMAC-signed gateway ↔ AI service requests |
| `ELASTICSEARCH_URL` | `http://127.0.0.1:9200` | Elasticsearch endpoint |
| `ELASTICSEARCH_INDEX` | `rag_v2_chunks` | Elasticsearch chunk index name |
| `GEMINI_API_KEY` | *(required for `gemini`)* | Google Gemini API key |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model used for `/internal/generate` |
| `GEMINI_EMBEDDING_MODEL` | `gemini-embedding-001` | Model used for embeddings |
| `EMBEDDING_PROVIDER` | `gemini` (`deterministic` in tests) | Embedding backend selector |
| `RATE_LIMIT_QUERY_MAX` | `20` | Max `/api/query` requests per window |
| `RATE_LIMIT_QUERY_WINDOW` | `60` | Rate-limit window in seconds |

---

## Testing & Security Verification

Run the full local security guardrail suite from PowerShell:

```powershell
.\scripts\verify-security.ps1
```

This executes:
1. **Spring Boot unit tests + ArchUnit** (`mvn -B test`)
2. **PITest mutation testing** on `com.rag.v2.security.*` and `com.rag.v2.rls.*` (minimum **80%** mutation threshold)
3. **FastAPI `pytest` suite** with coverage on `app/security`
4. **`mutmut` check** (runs on Linux/WSL/CI; prints instructions on native Windows)

To run tests individually:

```powershell
# Backend tests
cd backend && mvn test

# AI service tests
cd ai-service && python -m pytest
```
