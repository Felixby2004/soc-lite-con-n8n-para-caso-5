-- Cyber Soft · Paso 3 de 3 · Crear los accesos de Vercel y Cyber Soft.
-- Ejecuta todo el archivo en una sola consulta del SQL Editor como postgres.
CREATE OR REPLACE FUNCTION pg_temp.soclite_provision_access(
    reset_database_password boolean,
    reset_admin_password boolean
) RETURNS TABLE (postgres_role text, postgres_password text, admin_usuario text, admin_password text)
LANGUAGE plpgsql
SET search_path TO pg_catalog, soclite, extensions, public
AS $access$
DECLARE
    new_db_password text;
    new_admin_password text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('soclite:supabase:bootstrap', 0));
    IF to_regclass('soclite.research_access_samples') IS NULL THEN
        RAISE EXCEPTION 'Ejecuta primero db/supabase-init.sql y db/supabase-seed.sql.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM soclite.roles WHERE code = 'admin') THEN
        RAISE EXCEPTION 'Ejecuta primero db/supabase-seed.sql.';
    END IF;

    IF to_regprocedure('crypt(text,text)') IS NULL THEN
        IF to_regnamespace('extensions') IS NULL THEN
            CREATE SCHEMA extensions;
        END IF;
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'Habilita pgcrypto en Database → Extensions de Supabase y vuelve a ejecutar este paso.';
        END;
    END IF;
    IF to_regprocedure('crypt(text,text)') IS NULL
       OR to_regprocedure('gen_salt(text,integer)') IS NULL
       OR to_regprocedure('gen_random_bytes(integer)') IS NULL THEN
        RAISE EXCEPTION 'pgcrypto debe estar disponible en extensions o public para el rol postgres.';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soclite_app') THEN
        new_db_password := encode(gen_random_bytes(24), 'hex');
        EXECUTE format('CREATE ROLE soclite_app LOGIN PASSWORD %L', new_db_password);
    ELSIF reset_database_password THEN
        new_db_password := encode(gen_random_bytes(24), 'hex');
        EXECUTE format('ALTER ROLE soclite_app PASSWORD %L', new_db_password);
    END IF;

    GRANT USAGE ON SCHEMA soclite TO soclite_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA soclite TO soclite_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA soclite TO soclite_app;
    REVOKE UPDATE, DELETE ON soclite.audit_log FROM soclite_app;
    REVOKE INSERT, UPDATE, DELETE ON soclite.research_access_samples FROM soclite_app;

    IF NOT EXISTS (SELECT 1 FROM soclite.users WHERE username = 'admin') THEN
        new_admin_password := encode(gen_random_bytes(18), 'hex');
        INSERT INTO soclite.users (username, email, full_name, hashed_password, is_system)
        VALUES ('admin', 'admin@example.org', 'Administrador Cyber Soft',
                crypt(new_admin_password, gen_salt('bf', 12)), true);
    ELSIF reset_admin_password THEN
        new_admin_password := encode(gen_random_bytes(18), 'hex');
        UPDATE soclite.users
        SET hashed_password = crypt(new_admin_password, gen_salt('bf', 12))
        WHERE username = 'admin';
    END IF;

    INSERT INTO soclite.user_roles (user_id, role_id)
    SELECT u.id, r.id FROM soclite.users u CROSS JOIN soclite.roles r
    WHERE u.username = 'admin' AND r.code = 'admin'
    ON CONFLICT DO NOTHING;

    RETURN QUERY SELECT 'soclite_app'::text, new_db_password, 'admin'::text, new_admin_password;
END;
$access$;

SELECT * FROM pg_temp.soclite_provision_access(false, false);
