-- Ejecutar con administrador en la DB objetivo, no desde los planes.
-- Idempotente para un rol dedicado. No contiene ni establece contraseña.
-- PostgreSQL no tiene DENY: verificar privilegios heredados de PUBLIC (README).
BEGIN;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soclite_perf_ro') THEN
    CREATE ROLE soclite_perf_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END $$;
ALTER ROLE soclite_perf_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6;
ALTER ROLE soclite_perf_ro SET default_transaction_read_only = on;
ALTER ROLE soclite_perf_ro SET statement_timeout = '5s';
ALTER ROLE soclite_perf_ro SET lock_timeout = '1s';
DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO soclite_perf_ro', current_database());
END $$;
GRANT USAGE ON SCHEMA soclite TO soclite_perf_ro;
-- Permisos por columna: sin cuenta, IP, artefacto entrenado ni notas humanas.
GRANT SELECT (id, created_at, status, configuration) ON TABLE soclite.access_model_runs TO soclite_perf_ro;
GRANT SELECT (id, occurred_at, source, outcome, network, score) ON TABLE soclite.access_logs TO soclite_perf_ro;
COMMIT;
-- Establecer contraseña fuera del archivo versionado: psql \password soclite_perf_ro
-- Validar con sql/verify-readonly.sql; no se otorgan secuencias ni permisos futuros.
