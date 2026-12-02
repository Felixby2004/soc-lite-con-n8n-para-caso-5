BEGIN;
SET LOCAL search_path TO soclite, public;

-- Todos los escritores reservan el siguiente código hasta confirmar el incidente.
CREATE OR REPLACE FUNCTION next_incident_code() RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
    prefix text := 'INC-' || to_char(now() AT TIME ZONE 'UTC', 'YYYY') || '-';
    suffix text;
BEGIN
    PERFORM pg_advisory_xact_lock(60520261202);
    SELECT (coalesce(max(substring(incident_code FROM '[0-9]+$')::numeric), 0) + 1)::text
    INTO suffix FROM soclite.incidents WHERE incident_code ~ ('^' || prefix || '[0-9]+$');
    RETURN prefix || lpad(suffix, greatest(5, length(suffix)), '0');
END;
$$;
COMMIT;
