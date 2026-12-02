BEGIN;
SET LOCAL search_path TO soclite, public;

-- Reservar el turno antes de asignar los IDs, incluso en INSERT de varias filas.
CREATE OR REPLACE FUNCTION lock_audit_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(60520261201);
    RETURN NULL;
END;
$$;
CREATE OR REPLACE TRIGGER trg_audit_chain_lock BEFORE INSERT ON audit_log
FOR EACH STATEMENT EXECUTE FUNCTION lock_audit_chain();

-- Los escritores futuros comparten una representación estable de la fecha.
ALTER FUNCTION audit_log_chain() SET TimeZone TO 'UTC';
ALTER FUNCTION audit_log_chain() SET DateStyle TO 'ISO, YMD';
ALTER FUNCTION audit_log_chain() SET search_path TO soclite, public;
COMMIT;
