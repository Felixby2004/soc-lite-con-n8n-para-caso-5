BEGIN;

-- Reservar el turno antes de asignar los IDs, incluso en INSERT de varias filas.
CREATE OR REPLACE FUNCTION soclite.lock_audit_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(60520261201);
    RETURN NULL;
END;
$$;
CREATE OR REPLACE TRIGGER trg_audit_chain_lock BEFORE INSERT ON soclite.audit_log
FOR EACH STATEMENT EXECUTE FUNCTION soclite.lock_audit_chain();

-- Los escritores futuros comparten una representación estable de la fecha.
ALTER FUNCTION soclite.audit_log_chain() SET TimeZone TO 'UTC';
ALTER FUNCTION soclite.audit_log_chain() SET DateStyle TO 'ISO, YMD';
ALTER FUNCTION soclite.audit_log_chain() SET search_path TO pg_catalog;
COMMIT;
