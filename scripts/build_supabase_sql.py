"""Genera los scripts que se ejecutan por separado en el SQL Editor de Supabase."""
import csv
from pathlib import Path
import re

DB = Path(__file__).resolve().parents[1] / "db"
LOCK = "SELECT pg_advisory_xact_lock(hashtextextended('soclite:supabase:bootstrap', 0));"

RESEARCH_TABLE = """CREATE TABLE IF NOT EXISTS soclite.research_access_samples (
    source TEXT NOT NULL CHECK (source = 'synthetic-auth-v2'),
    event_key TEXT PRIMARY KEY,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    partition TEXT NOT NULL CHECK (partition IN ('development', 'validation', 'test')),
    label SMALLINT NOT NULL CHECK (label IN (0, 1)),
    heuristic_score SMALLINT NOT NULL,
    geo_available SMALLINT NOT NULL CHECK (geo_available IN (0, 1)),
    features DOUBLE PRECISION[] NOT NULL CHECK (array_length(features, 1) = 13)
);"""


def body(name: str) -> str:
    sql = (DB / name).read_text(encoding="utf-8-sig")
    return "\n".join(line for line in sql.splitlines() if line not in {"BEGIN;", "COMMIT;"}).strip()


def portable_schema() -> str:
    schema = "\n".join(
        line for line in body("schema.sql").splitlines()
        if not line.startswith(("CREATE EXTENSION", "SET search_path")) and "idx_alerts_desc_trgm" not in line
    )

    def enum(match: re.Match[str]) -> str:
        name = match[1]
        return f"""DO $enum$
BEGIN
    IF to_regtype('soclite.{name}') IS NULL THEN
        {match[0]}
    END IF;
END $enum$;"""

    schema = re.sub(r"^CREATE TYPE soclite\.(\w+)\s+AS ENUM\s*\(.*?\);", enum, schema, flags=re.MULTILINE | re.DOTALL)
    schema = re.sub(r"^CREATE (TABLE|(?:UNIQUE )?INDEX) ", r"CREATE \1 IF NOT EXISTS ", schema, flags=re.MULTILINE)
    return schema.replace("CREATE TRIGGER ", "CREATE OR REPLACE TRIGGER ")


def migrations() -> tuple[list[str], list[str]]:
    schema = []
    seed = []
    for path in sorted(DB.glob("0[3-7]-*.sql")):
        sql = body(path.name)
        ddl, marker, dml = sql.partition("INSERT INTO soclite.permissions")
        schema.append(ddl.rstrip())
        if marker:
            seed.append(marker + dml)
    return schema, seed


def dataset_seed() -> str:
    path = DB.parent / "data/synthetic-auth-v2.csv"
    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.reader(file)
        next(reader)
        rows = []
        for source, *fields in reader:
            if source != "synthetic-auth-v2" or len(fields) != 19 or any(
                "|" in value or "$dataset$" in value or "\n" in value or "\r" in value for value in fields
            ):
                raise ValueError("Formato inesperado en synthetic-auth-v2.csv")
            rows.append("|".join(fields))
    return """WITH source_rows AS (
    SELECT string_to_array(line, '|') AS f
    FROM unnest(string_to_array(btrim(replace($dataset$
""" + "\n".join(rows) + """
$dataset$, chr(13), ''), chr(10)), chr(10))) AS t(line)
)
INSERT INTO soclite.research_access_samples
    (source, event_key, timestamp_utc, partition, label, heuristic_score, geo_available, features)
SELECT 'synthetic-auth-v2', f[1], f[2]::timestamptz, f[3],
       f[4]::smallint, f[5]::smallint, f[6]::smallint, f[7:19]::double precision[]
FROM source_rows
ON CONFLICT (event_key) DO NOTHING;"""


def setup_sql(schema_migrations: list[str]) -> str:
    return "\n\n".join((
        """-- Cyber Soft · Paso 1 de 3 · Crear el esquema soclite con nombres explícitos.
-- Generado por scripts/build_supabase_sql.py. Ejecuta todo el archivo como postgres.
BEGIN;""",
        LOCK,
        portable_schema(),
        *schema_migrations,
        RESEARCH_TABLE,
        """CREATE TABLE IF NOT EXISTS soclite.hosted_report_files (
    report_id BIGINT PRIMARY KEY REFERENCES soclite.generated_reports(id) ON DELETE CASCADE,
    content BYTEA NOT NULL
);

REVOKE ALL ON SCHEMA soclite FROM PUBLIC;

-- Índice auxiliar. Un proyecto con extensiones restringidas puede omitirlo.
DO $trgm$
DECLARE
    extension_schema text;
BEGIN
    IF has_schema_privilege(to_regnamespace('extensions')::oid, 'CREATE')
       AND EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_trgm') THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'No hay permiso para instalar pg_trgm. Se omite el índice auxiliar.';
        END;
    END IF;

    SELECT n.nspname INTO extension_schema
    FROM pg_extension AS e JOIN pg_namespace AS n ON n.oid = e.extnamespace
    WHERE e.extname = 'pg_trgm' AND has_schema_privilege(n.oid, 'USAGE');
    IF extension_schema IS NOT NULL THEN
        EXECUTE format('CREATE INDEX IF NOT EXISTS idx_alerts_desc_trgm
                        ON soclite.alerts USING GIN (rule_description %I.gin_trgm_ops)', extension_schema);
    END IF;
END $trgm$;

COMMIT;

SELECT 'Esquema soclite listo' AS resultado,
       to_regclass('soclite.users') AS tabla_usuarios,
       to_regclass('soclite.research_access_samples') AS tabla_dataset;""",
    )) + "\n"


def seed_sql(permission_migrations: list[str]) -> str:
    seed = body("seed.sql")
    permissions = seed[seed.index("INSERT INTO soclite.permissions"):seed.index("-- 3. USUARIOS DEMO")]
    fixtures = seed[seed.index("INSERT INTO soclite.assets"):seed.index("-- 8. BITÁCORA")]
    return "\n\n".join((
        """-- Cyber Soft · Paso 2 de 3 · Poblar el esquema.
-- Generado por scripts/build_supabase_sql.py. Ejecuta todo después del paso 1.
BEGIN;""",
        LOCK,
        """DO $precheck$
BEGIN
    IF to_regclass('soclite.research_access_samples') IS NULL THEN
        RAISE EXCEPTION 'Ejecuta primero db/supabase-init.sql.';
    END IF;
END $precheck$;""",
        permissions.rstrip().rsplit("\n", 1)[0].rstrip(),
        *permission_migrations,
        fixtures.rstrip().rsplit("\n", 1)[0].rstrip(),
        dataset_seed(),
        """DO $verify$
BEGIN
    IF (SELECT count(*) FROM soclite.research_access_samples WHERE partition = 'development') <> 840
       OR (SELECT count(*) FROM soclite.research_access_samples WHERE partition = 'validation') <> 180
       OR (SELECT count(*) FROM soclite.research_access_samples WHERE partition = 'test') <> 180 THEN
        RAISE EXCEPTION 'El dataset existente no coincide con las particiones esperadas: 840/180/180.';
    END IF;
END $verify$;

COMMIT;

SELECT count(*) FILTER (WHERE partition = 'development') AS desarrollo,
       count(*) FILTER (WHERE partition = 'validation') AS validacion,
       count(*) FILTER (WHERE partition = 'test') AS prueba,
       count(*) AS total
FROM soclite.research_access_samples;""",
    )) + "\n"


if __name__ == "__main__":
    schema_steps, seed_steps = migrations()
    (DB / "supabase-init.sql").write_text(setup_sql(schema_steps), encoding="utf-8", newline="\n")
    (DB / "supabase-seed.sql").write_text(seed_sql(seed_steps), encoding="utf-8", newline="\n")
