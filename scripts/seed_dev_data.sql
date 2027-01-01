-- =============================================================================
-- Permission-Aware Multi-Tenant RAG v2
-- File: scripts/seed_dev_data.sql
-- Purpose: Idempotent dev/test seed data (150 users + docs, chunks, requests,
--          grants, query_history).
-- Login password for ALL seeded users: Password123!
-- =============================================================================

BEGIN;

-- Ensure tenant_a, tenant_b exist (preserve existing UUIDs) and add tenant_c
INSERT INTO tenants (name, is_active) VALUES
    ('tenant_a', TRUE),
    ('tenant_b', TRUE),
    ('tenant_c', TRUE)
ON CONFLICT (name) DO NOTHING;

DO $$
DECLARE
    v_hash TEXT := crypt('Password123!', gen_salt('bf', 12));
    v_tenants TEXT[] := ARRAY['tenant_a', 'tenant_b', 'tenant_c'];
    v_domains TEXT[] := ARRAY['a.com', 'b.com', 'c.com'];
    v_first TEXT[] := ARRAY[
        'Aarav','Vivaan','Aditya','Vihaan','Arjun','Sai','Reyansh','Ayaan','Krishna','Ishaan',
        'Ananya','Diya','Saanvi','Aadhya','Myra','Ira','Riya','Meera','Kavya','Priya',
        'Liam','Noah','Oliver','Elijah','Lucas','Mason','Logan','Ethan','Jacob','Daniel',
        'Emma','Olivia','Ava','Sophia','Mia','Amelia','Harper','Evelyn','Nora','Grace',
        'Rohan','Nikhil','Varun','Karan','Siddharth','Neha','Pooja','Sneha','Tanya','Divya'
    ];
    v_last TEXT[] := ARRAY[
        'Sharma','Patel','Verma','Gupta','Mehta','Nair','Reddy','Iyer','Singh','Kumar',
        'Smith','Johnson','Williams','Brown','Jones','Garcia','Miller','Davis','Wilson','Moore'
    ];
    v_depts TEXT[] := ARRAY[
        'ENGINEERING','FINANCE','HR','LEGAL','SALES','SECURITY','OPERATIONS','GENERAL'
    ];
    v_roles TEXT[] := ARRAY['ADMIN','EDITOR','EMPLOYEE','INTERN'];

    t_idx INT;
    i INT;
    v_tenant_id UUID;
    v_email TEXT;
    v_full_name TEXT;
    v_role TEXT;
    v_dept TEXT;
    v_clearance INT;
    v_status TEXT;
    v_admin_id UUID;
    v_doc_id UUID;
    v_doc_title TEXT;
    v_doc_dept TEXT;
    v_doc_class INT;
    v_allowed TEXT[];
    v_is_revoked BOOLEAN;
    v_req_user_id UUID;
    v_req_status TEXT;
    v_zero_vec vector(1536);
    v_vec_str TEXT;
    v_doc_specs RECORD;
BEGIN
    -- Build a small normalized placeholder vector(1536) string
    SELECT '[' || string_agg(
        CASE WHEN gs = 1 THEN '1.0' ELSE '0.0' END, ','
    ) || ']'
    INTO v_vec_str
    FROM generate_series(1, 1536) gs;
    v_zero_vec := v_vec_str::vector;

    FOR t_idx IN 1..3 LOOP
        SELECT id INTO v_tenant_id FROM tenants WHERE name = v_tenants[t_idx];

        -- -----------------------------------------------------------------
        -- 1. Seed 50 users per tenant (150 total new users)
        -- -----------------------------------------------------------------
        FOR i IN 1..50 LOOP
            -- Role distribution per 50 users:
            -- 1..5 ADMIN (10%), 6..15 EDITOR (20%), 16..38 EMPLOYEE (46%), 39..50 INTERN (24%)
            IF i <= 5 THEN
                v_role := 'ADMIN';
                v_clearance := 5;
            ELSIF i <= 15 THEN
                v_role := 'EDITOR';
                v_clearance := 3 + (i % 2); -- 3 or 4
            ELSIF i <= 38 THEN
                v_role := 'EMPLOYEE';
                v_clearance := 2 + (i % 2); -- 2 or 3
            ELSE
                v_role := 'INTERN';
                v_clearance := 1;
            END IF;

            -- Account status: mostly ENABLED, a few DISABLED (49) and LOCKED (50)
            IF i = 49 THEN
                v_status := 'DISABLED';
            ELSIF i = 50 THEN
                v_status := 'LOCKED';
            ELSE
                v_status := 'ENABLED';
            END IF;

            v_dept := v_depts[((i - 1) % array_length(v_depts, 1)) + 1];
            v_full_name := v_first[i] || ' ' || v_last[((i + t_idx - 1) % array_length(v_last, 1)) + 1];
            v_email := lower(v_role) || lpad(i::text, 2, '0') || '@' || v_domains[t_idx];

            INSERT INTO users (
                tenant_id, email, full_name, password_hash,
                role, dept, clearance_level, account_status
            )
            VALUES (
                v_tenant_id, v_email, v_full_name, v_hash,
                v_role, v_dept, v_clearance, v_status
            )
            ON CONFLICT (tenant_id, email) DO NOTHING;
        END LOOP;

        -- Pick an ADMIN user as document owner / approver for this tenant
        SELECT id INTO v_admin_id
        FROM users
        WHERE tenant_id = v_tenant_id AND role = 'ADMIN' AND account_status = 'ENABLED'
        ORDER BY created_at ASC
        LIMIT 1;

        -- -----------------------------------------------------------------
        -- 2. Seed 10 documents + 20 chunks per tenant (30 docs / 60 chunks)
        -- -----------------------------------------------------------------
        FOR i IN 1..10 LOOP
            CASE i
                WHEN 1 THEN v_doc_title := 'Employee Onboarding Handbook'; v_doc_dept := 'HR'; v_doc_class := 1; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE','INTERN']; v_is_revoked := FALSE;
                WHEN 2 THEN v_doc_title := 'IT Acceptable Use Policy'; v_doc_dept := 'SECURITY'; v_doc_class := 1; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE','INTERN']; v_is_revoked := FALSE;
                WHEN 3 THEN v_doc_title := 'Engineering Architecture Overview'; v_doc_dept := 'ENGINEERING'; v_doc_class := 2; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE']; v_is_revoked := FALSE;
                WHEN 4 THEN v_doc_title := 'Product Roadmap Q1-Q2'; v_doc_dept := 'GENERAL'; v_doc_class := 3; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE']; v_is_revoked := FALSE;
                WHEN 5 THEN v_doc_title := 'Sales Playbook 2027'; v_doc_dept := 'SALES'; v_doc_class := 2; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE']; v_is_revoked := FALSE;
                WHEN 6 THEN v_doc_title := 'Incident Response Runbook'; v_doc_dept := 'SECURITY'; v_doc_class := 4; v_allowed := ARRAY['ADMIN','EDITOR']; v_is_revoked := FALSE;
                WHEN 7 THEN v_doc_title := 'Vendor MSA Template'; v_doc_dept := 'LEGAL'; v_doc_class := 3; v_allowed := ARRAY['ADMIN','EDITOR']; v_is_revoked := FALSE;
                WHEN 8 THEN v_doc_title := 'Q4 Financial Forecast'; v_doc_dept := 'FINANCE'; v_doc_class := 5; v_allowed := ARRAY['ADMIN']; v_is_revoked := FALSE;
                WHEN 9 THEN v_doc_title := 'Executive Compensation Plan'; v_doc_dept := 'HR'; v_doc_class := 5; v_allowed := ARRAY['ADMIN']; v_is_revoked := FALSE;
                WHEN 10 THEN v_doc_title := 'Deprecated API Spec v1'; v_doc_dept := 'ENGINEERING'; v_doc_class := 2; v_allowed := ARRAY['ADMIN','EDITOR','EMPLOYEE']; v_is_revoked := TRUE;
            END CASE;

            IF NOT EXISTS (
                SELECT 1 FROM documents
                WHERE tenant_id = v_tenant_id AND title = v_doc_title
            ) THEN
                INSERT INTO documents (
                    tenant_id, owner_id, title, filename, mime_type,
                    dept, classification, allowed_roles, version, is_revoked
                )
                VALUES (
                    v_tenant_id,
                    v_admin_id,
                    v_doc_title,
                    lower(replace(v_doc_title, ' ', '_')) || '.pdf',
                    'application/pdf',
                    v_doc_dept,
                    v_doc_class,
                    v_allowed,
                    1,
                    v_is_revoked
                )
                RETURNING id INTO v_doc_id;

                -- Insert 2 chunks per document
                INSERT INTO chunks (
                    tenant_id, document_id, chunk_index, content,
                    embedding, dept, classification, allowed_roles, is_revoked
                )
                VALUES
                (
                    v_tenant_id, v_doc_id, 0,
                    format('[%s] %s — Section 1: Overview and key policies for the %s department (classification %s).',
                           v_tenants[t_idx], v_doc_title, v_doc_dept, v_doc_class),
                    v_zero_vec, v_doc_dept, v_doc_class, v_allowed, v_is_revoked
                ),
                (
                    v_tenant_id, v_doc_id, 1,
                    format('[%s] %s — Section 2: Operational guidelines, compliance rules, and escalation contacts.',
                           v_tenants[t_idx], v_doc_title),
                    v_zero_vec, v_doc_dept, v_doc_class, v_allowed, v_is_revoked
                );
            END IF;
        END LOOP;

        -- -----------------------------------------------------------------
        -- 3. Seed access_requests (6 per tenant: 2 PENDING, 2 APPROVED, 2 REJECTED)
        -- -----------------------------------------------------------------
        IF NOT EXISTS (SELECT 1 FROM access_requests WHERE tenant_id = v_tenant_id) THEN
            FOR i IN 1..6 LOOP
                SELECT id INTO v_req_user_id
                FROM users
                WHERE tenant_id = v_tenant_id AND role IN ('INTERN','EMPLOYEE') AND account_status = 'ENABLED'
                ORDER BY email
                OFFSET (i - 1) LIMIT 1;

                SELECT id INTO v_doc_id
                FROM documents
                WHERE tenant_id = v_tenant_id AND is_revoked = FALSE AND classification >= 3
                ORDER BY title
                OFFSET ((i - 1) % 4) LIMIT 1;

                IF i <= 2 THEN
                    v_req_status := 'PENDING';
                ELSIF i <= 4 THEN
                    v_req_status := 'APPROVED';
                ELSE
                    v_req_status := 'REJECTED';
                END IF;

                INSERT INTO access_requests (
                    tenant_id, document_id, requester_id, reason,
                    requested_hours, status, reviewed_by, decision_note, reviewed_at
                )
                VALUES (
                    v_tenant_id,
                    v_doc_id,
                    v_req_user_id,
                    'Need temporary read access for Q1 cross-team project review #' || i,
                    24 * (i % 3 + 1),
                    v_req_status,
                    CASE WHEN v_req_status = 'PENDING' THEN NULL ELSE v_admin_id END,
                    CASE
                        WHEN v_req_status = 'APPROVED' THEN 'Approved for project duration'
                        WHEN v_req_status = 'REJECTED' THEN 'Insufficient clearance for this document'
                        ELSE NULL
                    END,
                    CASE WHEN v_req_status = 'PENDING' THEN NULL ELSE NOW() - (i || ' hours')::interval END
                );

                -- Create active doc_grants for APPROVED requests
                IF v_req_status = 'APPROVED' THEN
                    INSERT INTO doc_grants (
                        tenant_id, document_id, user_id, granted_by,
                        access_level, expires_at, is_active
                    )
                    VALUES (
                        v_tenant_id,
                        v_doc_id,
                        v_req_user_id,
                        v_admin_id,
                        'READ',
                        NOW() + ((i * 24) || ' hours')::interval,
                        TRUE
                    );
                END IF;
            END LOOP;
        END IF;

        -- -----------------------------------------------------------------
        -- 4. Seed query_history (8 per tenant across last 7 days)
        -- -----------------------------------------------------------------
        IF NOT EXISTS (SELECT 1 FROM query_history WHERE tenant_id = v_tenant_id) THEN
            FOR i IN 1..8 LOOP
                SELECT id INTO v_req_user_id
                FROM users
                WHERE tenant_id = v_tenant_id AND account_status = 'ENABLED'
                ORDER BY email
                OFFSET (i - 1) LIMIT 1;

                SELECT id INTO v_doc_id
                FROM documents
                WHERE tenant_id = v_tenant_id AND is_revoked = FALSE
                ORDER BY title
                OFFSET ((i - 1) % 8) LIMIT 1;

                INSERT INTO query_history (
                    tenant_id, user_id, asked_date, asked_at,
                    question, answer_preview, cited_doc_ids,
                    tokens_used, latency_ms, status
                )
                VALUES (
                    v_tenant_id,
                    v_req_user_id,
                    CURRENT_DATE - (i - 1),
                    NOW() - ((i - 1) || ' days')::interval,
                    'What is our policy regarding item #' || i || '?',
                    'Based on authorized internal documentation, policy #' || i || ' applies to your department...',
                    ARRAY[v_doc_id],
                    180 + (i * 35),
                    240 + (i * 45),
                    'COMPLETED'
                );
            END LOOP;
        END IF;
    END LOOP;
END $$;

COMMIT;
