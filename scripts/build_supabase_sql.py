"""Regenera el script autónomo que se pega en el SQL Editor de Supabase."""
import csv
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "db"


def body(name: str) -> str:
    sql = (DB / name).read_text(encoding="utf-8-sig")
    return "\n".join(line for line in sql.splitlines() if line not in {"BEGIN;", "COMMIT;"}).strip()


def dataset_seed() -> str:
    path = DB.parent / "data/synthetic-auth-v2.csv"
    with path.open(encoding="utf-8", newline="") as file:
        rows = csv.reader(file)
        next(rows)
        values = []
        for source, key, at, split, label, score, geo, *features in rows:
            fields = ["'" + value.replace("'", "''") + "'" for value in (source, key, at, split)]
            vector = "ARRAY[" + ", ".join(str(float(value)) for value in features) + "]"
            values.append("  (" + ", ".join((*fields, str(int(label)), str(int(score)), str(int(geo)), vector)) + ")")
    return """CREATE TABLE soclite.research_access_samples (
    source TEXT NOT NULL CHECK (source = 'synthetic-auth-v2'),
    event_key TEXT PRIMARY KEY,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    partition TEXT NOT NULL CHECK (partition IN ('development', 'validation', 'test')),
    label SMALLINT NOT NULL CHECK (label IN (0, 1)),
    heuristic_score SMALLINT NOT NULL,
    geo_available SMALLINT NOT NULL CHECK (geo_available IN (0, 1)),
    features DOUBLE PRECISION[] NOT NULL CHECK (array_length(features, 1) = 13)
);

INSERT INTO soclite.research_access_samples
    (source, event_key, timestamp_utc, partition, label, heuristic_score, geo_available, features)
VALUES
""" + ",\n".join(values) + ";"


def build() -> str:
    schema = "\n".join(
        line for line in body("schema.sql").splitlines()
        if not line.startswith("CREATE EXTENSION")
    ).replace("SET search_path TO soclite, public;", "SET LOCAL search_path TO soclite, extensions, public;")
    seed = body("seed.sql")
    permissions = seed.split("-- 3. USUARIOS DEMO", 1)[0].rstrip().rsplit("\n", 1)[0]
    fixtures = seed[seed.index("INSERT INTO assets"):seed.index("-- 8. BITÁCORA")].rstrip().rsplit("\n", 1)[0]
    migrations = [
        body(path.name).replace("soclite, public;", "soclite, extensions, public;")
        for path in sorted(DB.glob("0[3-7]-*.sql"))
    ]
    return "\n\n".join((
        """-- SOC-Lite · Instalación inicial en un proyecto Supabase dedicado.
-- Generado por scripts/build_supabase_sql.py. Ejecutar el archivo completo una sola vez.
-- Copia las dos contraseñas de la última consulta. Se generan dentro de PostgreSQL.
BEGIN;

SELECT pg_advisory_xact_lock(hashtextextended('soclite:supabase:bootstrap', 0));
DO $$
BEGIN
    IF to_regnamespace('soclite') IS NOT NULL OR EXISTS (SELECT FROM pg_roles WHERE rolname = 'soclite_app') THEN
        RAISE EXCEPTION 'SOC-Lite ya está inicializado o sus nombres ya existen. Usa un proyecto Supabase nuevo.';
    END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS btree_gin WITH SCHEMA extensions;""",
        schema,
        permissions.replace("SET search_path TO soclite, public;", "SET LOCAL search_path TO soclite, extensions, public;"),
        *migrations,
        dataset_seed(),
        """CREATE TABLE soclite.hosted_report_files (
    report_id BIGINT PRIMARY KEY REFERENCES soclite.generated_reports(id) ON DELETE CASCADE,
    content BYTEA NOT NULL
);

CREATE TEMP TABLE soclite_initial_credentials ON COMMIT PRESERVE ROWS AS
SELECT encode(gen_random_bytes(24), 'hex') AS postgres_password,
       encode(gen_random_bytes(18), 'hex') AS admin_password;

DO $$
BEGIN
    EXECUTE format('CREATE ROLE soclite_app LOGIN PASSWORD %L',
                   (SELECT postgres_password FROM pg_temp.soclite_initial_credentials));
END $$;

REVOKE ALL ON SCHEMA soclite FROM PUBLIC;
GRANT USAGE ON SCHEMA soclite, extensions TO soclite_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA soclite TO soclite_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA soclite TO soclite_app;
REVOKE UPDATE, DELETE ON soclite.audit_log FROM soclite_app;
REVOKE INSERT, UPDATE, DELETE ON soclite.research_access_samples FROM soclite_app;

INSERT INTO soclite.users (username, email, full_name, hashed_password, is_system)
SELECT 'admin', 'admin@example.org', 'Administrador SOC-Lite', crypt(admin_password, gen_salt('bf',12)), true
FROM pg_temp.soclite_initial_credentials;

INSERT INTO soclite.user_roles (user_id, role_id)
SELECT u.id, r.id FROM soclite.users u CROSS JOIN soclite.roles r
WHERE u.username = 'admin' AND r.code = 'admin';""",
        fixtures,
        """COMMIT;

SELECT 'soclite_app' AS postgres_role, postgres_password, 'admin' AS admin_usuario, admin_password
FROM pg_temp.soclite_initial_credentials;""",
    )) + "\n"


if __name__ == "__main__":
    (DB / "supabase-init.sql").write_text(build(), encoding="utf-8", newline="\n")
