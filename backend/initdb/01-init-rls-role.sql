-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
-- Dedicated PostgreSQL 17 runtime role without superuser or BYPASSRLS (DISA STIG V6R5 / QA-PG17-RLS).

DO $$
DECLARE
    v_runtime_password TEXT := coalesce(nullif(current_setting('hub.runtime_password', true), ''), 'app_password');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_runtime_user') THEN
        EXECUTE format(
            'CREATE ROLE app_runtime_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
            v_runtime_password
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE app_runtime_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
            v_runtime_password
        );
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO app_runtime_user', current_database());
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO app_runtime_user;

-- Default privileges for objects created by the migration role:
-- SELECT and INSERT only (WORM-safe by default; mutable tables explicitly receive UPDATE/DELETE in migrations after FORCE RLS).
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT ON TABLES TO app_runtime_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO app_runtime_user;
