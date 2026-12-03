-- Cyber Soft · Paso 1 de 3 · Crear el esquema soclite con nombres explícitos.
-- Generado por scripts/build_supabase_sql.py. Ejecuta todo el archivo como postgres.
BEGIN;

SELECT pg_advisory_xact_lock(hashtextextended('soclite:supabase:bootstrap', 0));

-- =====================================================================
-- Cyber Soft · Esquema PostgreSQL 15+  (base de datos principal)
-- Autor: Arquitectura de Soluciones · Ciberseguridad
-- Normas de referencia: ISO/IEC 27001:2022 (A.8.15, A.5.24, A.5.28),
--                        NIST CSF 2.0 (DE.AE, RS.AN, RS.MA, GV.OC)
-- Ejecutar:  psql -U soclite -d soclite -f db/schema.sql
-- =====================================================================



CREATE SCHEMA IF NOT EXISTS soclite;

-- ---------------------------------------------------------------------
-- 1. TIPOS ENUMERADOS
-- ---------------------------------------------------------------------
DO $enum$
BEGIN
    IF to_regtype('soclite.severity_level') IS NULL THEN
        CREATE TYPE soclite.severity_level  AS ENUM ('info','low','medium','high','critical');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.alert_status') IS NULL THEN
        CREATE TYPE soclite.alert_status    AS ENUM ('pending','enriching','triaged','escalated','closed','false_positive');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.triage_verdict') IS NULL THEN
        CREATE TYPE soclite.triage_verdict  AS ENUM ('true_positive','false_positive','benign','suspicious','inconclusive');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.incident_status') IS NULL THEN
        CREATE TYPE soclite.incident_status AS ENUM ('open','in_progress','contained','resolved','closed');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.priority_level') IS NULL THEN
        CREATE TYPE soclite.priority_level  AS ENUM ('p1','p2','p3','p4');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.source_type') IS NULL THEN
        CREATE TYPE soclite.source_type     AS ENUM ('wazuh','opnsense','suricata','zeek','manual','api');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.audit_result') IS NULL THEN
        CREATE TYPE soclite.audit_result    AS ENUM ('success','failure','denied');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.audit_action') IS NULL THEN
        CREATE TYPE soclite.audit_action    AS ENUM ('LOGIN','LOGOUT','LOGIN_FAILED','CREATE','READ','UPDATE',
                                     'DELETE','EXPORT','TRIAGE_RUN','TRIAGE_FEEDBACK',
                                     'ROLE_ASSIGN','CONFIG_CHANGE');
    END IF;
END $enum$;
DO $enum$
BEGIN
    IF to_regtype('soclite.report_format') IS NULL THEN
        CREATE TYPE soclite.report_format   AS ENUM ('pdf','docx','xlsx','csv');
    END IF;
END $enum$;

-- ---------------------------------------------------------------------
-- 2. RBAC: usuarios, roles, permisos
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.users (
    id                BIGSERIAL PRIMARY KEY,
    username          VARCHAR(64)  NOT NULL UNIQUE,
    email             VARCHAR(255) NOT NULL UNIQUE,
    full_name         VARCHAR(160) NOT NULL,
    hashed_password   TEXT         NOT NULL,
    is_active         BOOLEAN      NOT NULL DEFAULT TRUE,
    is_system         BOOLEAN      NOT NULL DEFAULT FALSE,
    must_change_pwd   BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_enabled       BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_secret        TEXT,
    failed_attempts   SMALLINT     NOT NULL DEFAULT 0,
    locked_until      TIMESTAMPTZ,
    last_login_at     TIMESTAMPTZ,
    last_login_ip     INET,
    phone             VARCHAR(32),
    department        VARCHAR(120),
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ,
    CONSTRAINT users_username_len CHECK (char_length(username) >= 3)
);
CREATE INDEX IF NOT EXISTS idx_users_active  ON soclite.users (is_active) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_users_email_l ON soclite.users (lower(email));

CREATE TABLE IF NOT EXISTS soclite.roles (
    id           BIGSERIAL PRIMARY KEY,
    code         VARCHAR(48)  NOT NULL UNIQUE,   -- admin, soc_manager, analyst, auditor, viewer
    name         VARCHAR(96)  NOT NULL,
    description  TEXT,
    is_system    BOOLEAN      NOT NULL DEFAULT FALSE, -- no borrable
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soclite.permissions (
    id       BIGSERIAL PRIMARY KEY,
    code     VARCHAR(64) NOT NULL UNIQUE,   -- alerts:read
    module   VARCHAR(48) NOT NULL,          -- alerts
    action   VARCHAR(48) NOT NULL,          -- read
    description TEXT
);
CREATE INDEX IF NOT EXISTS idx_permissions_module ON soclite.permissions (module);

CREATE TABLE IF NOT EXISTS soclite.user_roles (
    user_id     BIGINT NOT NULL REFERENCES soclite.users(id) ON DELETE CASCADE,
    role_id     BIGINT NOT NULL REFERENCES soclite.roles(id) ON DELETE CASCADE,
    granted_by  BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS soclite.role_permissions (
    role_id       BIGINT NOT NULL REFERENCES soclite.roles(id) ON DELETE CASCADE,
    permission_id BIGINT NOT NULL REFERENCES soclite.permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS soclite.refresh_tokens (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES soclite.users(id) ON DELETE CASCADE,
    jti         UUID   NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    token_hash  TEXT   NOT NULL,
    issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    ip_address  INET,
    user_agent  TEXT
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON soclite.refresh_tokens (user_id) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------
-- 3. INVENTARIO DE ACTIVOS (contexto para el triaje)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.assets (
    id             BIGSERIAL PRIMARY KEY,
    hostname       VARCHAR(160) NOT NULL,
    ip_address     INET,
    mac_address    MACADDR,
    asset_type     VARCHAR(48)  NOT NULL DEFAULT 'server', -- server|workstation|firewall|ot|cloud|mobile
    criticality    VARCHAR(16)  NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low','medium','high','critical')),
    business_owner VARCHAR(160),
    location       VARCHAR(120),
    os_family      VARCHAR(64),
    tags           TEXT[]       NOT NULL DEFAULT '{}',
    is_internet_facing BOOLEAN  NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (hostname)
);
CREATE INDEX IF NOT EXISTS idx_assets_ip ON soclite.assets (ip_address);

-- ---------------------------------------------------------------------
-- 4. ALERTAS (núcleo)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.alerts (
    id                 BIGSERIAL PRIMARY KEY,
    alert_fingerprint  VARCHAR(255) NOT NULL UNIQUE,   -- clave de idempotencia
    external_id        VARCHAR(160),
    source_type        soclite.source_type  NOT NULL DEFAULT 'wazuh',
    source_name        VARCHAR(120),
    rule_id            VARCHAR(64),
    rule_level         SMALLINT,                       -- nivel crudo del SIEM (0-15 Wazuh)
    rule_description   TEXT,
    rule_groups        TEXT[] NOT NULL DEFAULT '{}',
    severity           soclite.severity_level NOT NULL DEFAULT 'medium',
    severity_raw       SMALLINT,
    status             soclite.alert_status NOT NULL DEFAULT 'pending',
    source_ip          INET,
    source_port        INTEGER,
    dest_ip            INET,
    dest_port          INTEGER,
    protocol           VARCHAR(16),
    agent_id           VARCHAR(64),
    agent_name         VARCHAR(160),
    asset_id           BIGINT REFERENCES soclite.assets(id) ON DELETE SET NULL,
    mitre_technique    VARCHAR(24),
    mitre_tactic       VARCHAR(48),
    full_log           TEXT,
    raw_payload        JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_score         SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
    verdict            soclite.triage_verdict,
    dedup_count        INTEGER NOT NULL DEFAULT 1,
    is_suppressed      BOOLEAN NOT NULL DEFAULT FALSE,
    assigned_to        BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    occurred_at        TIMESTAMPTZ NOT NULL,
    ingested_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    triaged_at         TIMESTAMPTZ,
    closed_at          TIMESTAMPTZ,
    mttt_seconds       INTEGER,                        -- Mean Time To Triage
    mttr_seconds       INTEGER,                        -- Mean Time To Respond
    sla_due_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_alerts_occurred   ON soclite.alerts (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON soclite.alerts (status, severity, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip  ON soclite.alerts (source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_agent      ON soclite.alerts (agent_name);
CREATE INDEX IF NOT EXISTS idx_alerts_rule       ON soclite.alerts (rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_assigned   ON soclite.alerts (assigned_to) WHERE status NOT IN ('closed','false_positive');
CREATE INDEX IF NOT EXISTS idx_alerts_risk       ON soclite.alerts (risk_score DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_alerts_raw_gin    ON soclite.alerts USING GIN (raw_payload jsonb_path_ops);
CREATE INDEX IF NOT EXISTS idx_alerts_groups_gin ON soclite.alerts USING GIN (rule_groups);

COMMENT ON COLUMN soclite.alerts.alert_fingerprint IS 'sha256(source_type|rule_id|source_ip|bucket temporal) — deduplicación';

-- ---------------------------------------------------------------------
-- 5. ENRIQUECIMIENTO (IOC externos)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.enrichment_data (
    id            BIGSERIAL PRIMARY KEY,
    alert_id      BIGINT NOT NULL REFERENCES soclite.alerts(id) ON DELETE CASCADE,
    provider      VARCHAR(48) NOT NULL,      -- virustotal|abuseipdb|geoip|shodan|otx|misp|whois
    indicator     VARCHAR(512) NOT NULL,
    indicator_type VARCHAR(24) NOT NULL,     -- ip|domain|url|hash|email|cve
    verdict       VARCHAR(24),               -- malicious|suspicious|clean|unknown
    score         NUMERIC(6,2),              -- 0-100 o ratio del proveedor
    malicious_count INTEGER,
    total_engines  INTEGER,
    country       VARCHAR(64),
    asn           VARCHAR(64),
    as_owner      VARCHAR(160),
    raw_response  JSONB NOT NULL DEFAULT '{}'::jsonb,
    cache_hit     BOOLEAN NOT NULL DEFAULT FALSE,
    queried_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ,
    UNIQUE (alert_id, provider, indicator, indicator_type)
);
CREATE INDEX IF NOT EXISTS idx_enrich_alert    ON soclite.enrichment_data (alert_id);
CREATE INDEX IF NOT EXISTS idx_enrich_indicator ON soclite.enrichment_data (indicator, indicator_type);
CREATE INDEX IF NOT EXISTS idx_enrich_verdict  ON soclite.enrichment_data (verdict);

-- ---------------------------------------------------------------------
-- 6. RESULTADOS DE TRIAJE (salida LLM)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.triage_results (
    id                  BIGSERIAL PRIMARY KEY,
    alert_id            BIGINT NOT NULL REFERENCES soclite.alerts(id) ON DELETE CASCADE,
    verdict             soclite.triage_verdict NOT NULL,
    severity            soclite.severity_level NOT NULL,
    risk_score          SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
    confidence          NUMERIC(4,3) CHECK (confidence BETWEEN 0 AND 1),
    summary             TEXT NOT NULL,
    reasoning           JSONB NOT NULL DEFAULT '[]'::jsonb,   -- cadena de razonamiento
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,   -- [{order,action,priority}]
    mitre_techniques    TEXT[] NOT NULL DEFAULT '{}',
    iocs                JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_name          VARCHAR(96) NOT NULL,
    model_provider      VARCHAR(32) NOT NULL DEFAULT 'ollama', -- ollama|openai|azure
    prompt_version      VARCHAR(24) NOT NULL DEFAULT 'triage_v1',
    temperature         NUMERIC(3,2) DEFAULT 0.1,
    tokens_in           INTEGER,
    tokens_out          INTEGER,
    cost_usd            NUMERIC(10,6) DEFAULT 0,
    latency_ms          INTEGER,
    tools_used          TEXT[] NOT NULL DEFAULT '{}',
    langsmith_run_id    VARCHAR(96),
    trace_id            UUID,
    human_feedback      VARCHAR(24),                          -- confirmed_tp|confirmed_fp|unknown
    feedback_comment    TEXT,
    feedback_by         BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    feedback_at         TIMESTAMPTZ,
    is_current          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_triage_alert   ON soclite.triage_results (alert_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_triage_verdict ON soclite.triage_results (verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_triage_model   ON soclite.triage_results (model_name, prompt_version);
CREATE UNIQUE INDEX IF NOT EXISTS uq_triage_current ON soclite.triage_results (alert_id) WHERE is_current;

-- ---------------------------------------------------------------------
-- 7. INCIDENTES
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.incidents (
    id             BIGSERIAL PRIMARY KEY,
    incident_code  VARCHAR(32) NOT NULL UNIQUE,   -- INC-2025-00088
    title          VARCHAR(255) NOT NULL,
    description    TEXT,
    status         soclite.incident_status NOT NULL DEFAULT 'open',
    priority       soclite.priority_level  NOT NULL DEFAULT 'p3',
    severity       soclite.severity_level  NOT NULL DEFAULT 'medium',
    category       VARCHAR(64),                   -- malware|intrusion|phishing|dos|insider|other
    mitre_tactics  TEXT[] NOT NULL DEFAULT '{}',
    detected_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    contained_at   TIMESTAMPTZ,
    resolved_at    TIMESTAMPTZ,
    closed_at      TIMESTAMPTZ,
    owner_id       BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    external_ticket_id VARCHAR(64),
    external_ticket_url TEXT,
    impact         TEXT,
    root_cause     TEXT,
    lessons_learned TEXT,
    created_by     BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON soclite.incidents (status, priority, detected_at DESC);

CREATE TABLE IF NOT EXISTS soclite.incident_alerts (
    incident_id BIGINT NOT NULL REFERENCES soclite.incidents(id) ON DELETE CASCADE,
    alert_id    BIGINT NOT NULL REFERENCES soclite.alerts(id)    ON DELETE CASCADE,
    linked_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    linked_by   BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS soclite.incident_actions (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  BIGINT NOT NULL REFERENCES soclite.incidents(id) ON DELETE CASCADE,
    action_type  VARCHAR(48) NOT NULL,   -- isolate_host|block_ip|reset_credentials|ticket|notify|forensics
    description  TEXT NOT NULL,
    status       VARCHAR(24) NOT NULL DEFAULT 'pending', -- pending|running|done|failed
    automated    BOOLEAN NOT NULL DEFAULT FALSE,
    performed_by BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    result       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_incident_actions ON soclite.incident_actions (incident_id, created_at DESC);

-- ---------------------------------------------------------------------
-- 8. BITÁCORA DE AUDITORÍA (rastro inmutable)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.audit_log (
    id           BIGSERIAL PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id      BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    username     VARCHAR(64),                     -- desnormalizado: sobrevive al borrado
    module       VARCHAR(48) NOT NULL,            -- auth|users|roles|alerts|triage|incidents|dashboard|reports|audit|settings
    action       soclite.audit_action NOT NULL,
    entity       VARCHAR(48),
    entity_id    VARCHAR(64),
    result       soclite.audit_result NOT NULL DEFAULT 'success',
    detail       TEXT,
    before_data  JSONB,
    after_data   JSONB,
    changes      JSONB,                           -- diff calculado
    ip_address   INET,
    user_agent   TEXT,
    http_method  VARCHAR(10),
    http_path    TEXT,
    http_status  SMALLINT,
    duration_ms  INTEGER,
    trace_id     UUID,
    session_id   VARCHAR(64),
    severity     VARCHAR(16) NOT NULL DEFAULT 'info',   -- info|warning|critical (para SIEM interno)
    hash_prev    CHAR(64),
    hash_self    CHAR(64)
);
CREATE INDEX IF NOT EXISTS idx_audit_occurred ON soclite.audit_log (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user     ON soclite.audit_log (user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_module   ON soclite.audit_log (module, action, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_entity   ON soclite.audit_log (entity, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_result   ON soclite.audit_log (result) WHERE result <> 'success';

-- Regla de negocio: la bitácora no se modifica ni se borra (ISO 27001 A.8.15)
CREATE OR REPLACE RULE audit_log_no_update AS ON UPDATE TO soclite.audit_log DO INSTEAD NOTHING;
CREATE OR REPLACE RULE audit_log_no_delete AS ON DELETE TO soclite.audit_log DO INSTEAD NOTHING;

-- Función de encadenamiento de hashes (evidencia a prueba de manipulación)
CREATE OR REPLACE FUNCTION soclite.audit_log_chain() RETURNS TRIGGER AS $$
DECLARE prev_hash CHAR(64);
BEGIN
    SELECT hash_self INTO prev_hash FROM soclite.audit_log ORDER BY id DESC LIMIT 1;
    NEW.hash_prev := COALESCE(prev_hash, repeat('0', 64));
    NEW.hash_self := encode(sha256(convert_to(
        NEW.hash_prev || NEW.occurred_at::text || COALESCE(NEW.username,'') ||
        NEW.module || NEW.action::text || COALESCE(NEW.entity_id,'') || NEW.result::text, 'UTF8')), 'hex');
    RETURN NEW;
END; $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER trg_audit_chain BEFORE INSERT ON soclite.audit_log
FOR EACH ROW EXECUTE FUNCTION soclite.audit_log_chain();

-- ---------------------------------------------------------------------
-- 9. AGREGADOS PARA DASHBOARD (refresco por job nocturno / n8n)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.alert_metrics_daily (
    metric_date    DATE NOT NULL,
    source_type    soclite.source_type NOT NULL,
    severity       soclite.severity_level NOT NULL,
    alerts_total   INTEGER NOT NULL DEFAULT 0,
    alerts_tp      INTEGER NOT NULL DEFAULT 0,
    alerts_fp      INTEGER NOT NULL DEFAULT 0,
    alerts_escalated INTEGER NOT NULL DEFAULT 0,
    mttt_avg_sec   NUMERIC(10,2),
    mttt_p95_sec   NUMERIC(10,2),
    mttr_avg_sec   NUMERIC(10,2),
    automation_rate NUMERIC(5,4),
    PRIMARY KEY (metric_date, source_type, severity)
);
CREATE INDEX IF NOT EXISTS idx_metrics_date ON soclite.alert_metrics_daily (metric_date DESC);

CREATE TABLE IF NOT EXISTS soclite.kpi_targets (
    id           BIGSERIAL PRIMARY KEY,
    kpi_code     VARCHAR(48) NOT NULL UNIQUE,   -- mttt_critical, fp_rate, sla_high
    description  TEXT NOT NULL,
    target_value NUMERIC(12,4) NOT NULL,
    unit         VARCHAR(24) NOT NULL,          -- seconds|percent|count
    direction    VARCHAR(16) NOT NULL DEFAULT 'lower_is_better',
    is_active    BOOLEAN NOT NULL DEFAULT TRUE
);

-- ---------------------------------------------------------------------
-- 10. INTEGRACIONES, NOTIFICACIONES Y REPORTES
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS soclite.integrations (
    id            BIGSERIAL PRIMARY KEY,
    code          VARCHAR(48) NOT NULL UNIQUE,  -- wazuh|virustotal|abuseipdb|slack|osticket|ollama
    name          VARCHAR(120) NOT NULL,
    category      VARCHAR(48) NOT NULL,         -- siem|ti|notification|ticketing|llm
    base_url      TEXT,
    is_enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    config        JSONB NOT NULL DEFAULT '{}'::jsonb,   -- sin secretos en claro
    secret_ref    VARCHAR(120),                          -- referencia a Vault/.env
    last_ok_at    TIMESTAMPTZ,
    last_error    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soclite.notifications (
    id           BIGSERIAL PRIMARY KEY,
    alert_id     BIGINT REFERENCES soclite.alerts(id) ON DELETE CASCADE,
    incident_id  BIGINT REFERENCES soclite.incidents(id) ON DELETE CASCADE,
    channel      VARCHAR(24) NOT NULL,          -- slack|telegram|email|teams
    target       VARCHAR(160),
    severity     soclite.severity_level,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       VARCHAR(24) NOT NULL DEFAULT 'queued', -- queued|sent|failed
    attempts     SMALLINT NOT NULL DEFAULT 0,
    sent_at      TIMESTAMPTZ,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notif_status ON soclite.notifications (status, created_at DESC);

CREATE TABLE IF NOT EXISTS soclite.generated_reports (
    id            BIGSERIAL PRIMARY KEY,
    report_type   VARCHAR(48) NOT NULL,        -- operational|management|audit
    report_format soclite.report_format NOT NULL,
    title         VARCHAR(255) NOT NULL,
    period_from   TIMESTAMPTZ,
    period_to     TIMESTAMPTZ,
    file_path     TEXT NOT NULL,
    file_size     BIGINT,
    checksum_sha256 CHAR(64),
    parameters    JSONB NOT NULL DEFAULT '{}'::jsonb,
    requested_by  BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    status        VARCHAR(24) NOT NULL DEFAULT 'completed',
    error         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_reports_type ON soclite.generated_reports (report_type, created_at DESC);

-- ---------------------------------------------------------------------
-- 11. VISTAS DE APOYO (dashboard y reportes)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW soclite.v_alert_triage AS
SELECT a.id, a.alert_fingerprint, a.source_type, a.rule_id, a.rule_description,
       a.severity AS severity_siem, t.severity AS severity_llm, a.status, a.risk_score,
       t.verdict, t.confidence, t.summary, t.model_name, t.prompt_version,
       a.source_ip, a.agent_name, a.occurred_at, a.triaged_at, a.mttt_seconds,
       a.assigned_to, t.human_feedback
FROM soclite.alerts a
LEFT JOIN soclite.triage_results t ON t.alert_id = a.id AND t.is_current
WHERE a.deleted_at IS NULL;

CREATE OR REPLACE VIEW soclite.v_fp_rate_by_rule AS
SELECT a.rule_id,
       a.rule_description,
       count(*)                                             AS total,
       count(*) FILTER (WHERE t.verdict = 'false_positive')  AS fp,
       round(100.0 * count(*) FILTER (WHERE t.verdict = 'false_positive') / NULLIF(count(*),0), 2) AS fp_pct,
       round(avg(a.mttt_seconds), 1)                        AS mttt_avg_sec
FROM soclite.alerts a
JOIN soclite.triage_results t ON t.alert_id = a.id AND t.is_current
WHERE a.deleted_at IS NULL
GROUP BY a.rule_id, a.rule_description
ORDER BY total DESC;

CREATE OR REPLACE VIEW soclite.v_mttt_daily AS
SELECT date_trunc('day', occurred_at)::date AS dia,
       severity,
       count(*)                     AS n,
       round(avg(mttt_seconds))     AS mttt_avg_sec,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY mttt_seconds) AS mttt_p95_sec
FROM soclite.alerts
WHERE deleted_at IS NULL AND mttt_seconds IS NOT NULL
GROUP BY 1, 2
ORDER BY 1 DESC;

CREATE OR REPLACE VIEW soclite.v_analyst_workload AS
SELECT u.id AS user_id, u.username, u.full_name,
       count(a.id) FILTER (WHERE a.status IN ('pending','enriching','triaged')) AS abiertas,
       count(a.id) FILTER (WHERE a.status = 'escalated') AS escaladas,
       count(a.id) FILTER (WHERE a.status IN ('closed','false_positive')) AS cerradas,
       round(avg(a.mttt_seconds)) AS mttt_promedio
FROM soclite.users u
LEFT JOIN soclite.alerts a ON a.assigned_to = u.id AND a.deleted_at IS NULL
WHERE u.deleted_at IS NULL
GROUP BY u.id, u.username, u.full_name
ORDER BY abiertas DESC;

-- ---------------------------------------------------------------------
-- 12. TRIGGERS DE MANTENIMIENTO
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION soclite.touch_updated_at() RETURNS TRIGGER AS $$
BEGIN NEW.updated_at := now(); RETURN NEW; END; $$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','assets','alerts','incidents'] LOOP
    EXECUTE format('CREATE OR REPLACE TRIGGER trg_touch_%1$s BEFORE UPDATE ON soclite.%1$I
                    FOR EACH ROW EXECUTE FUNCTION soclite.touch_updated_at();', t);
  END LOOP;
END $$;

-- Cálculo automático de MTTT y SLA al pasar a estado triaged
CREATE OR REPLACE FUNCTION soclite.compute_mttt() RETURNS TRIGGER AS $$
BEGIN
    IF NEW.status IN ('triaged','escalated','closed','false_positive') AND NEW.mttt_seconds IS NULL THEN
        NEW.mttt_seconds := GREATEST(0, EXTRACT(EPOCH FROM (now() - NEW.occurred_at))::int);
    END IF;
    IF NEW.status IN ('closed','false_positive') AND NEW.closed_at IS NULL THEN
        NEW.closed_at  := now();
        NEW.mttr_seconds := GREATEST(0, EXTRACT(EPOCH FROM (now() - NEW.occurred_at))::int);
    END IF;
    -- SLA por severidad: crítica 15 min, alta 1 h, media 8 h, baja 24 h
    IF NEW.sla_due_at IS NULL THEN
        NEW.sla_due_at := NEW.occurred_at + CASE NEW.severity
            WHEN 'critical' THEN INTERVAL '15 minutes'
            WHEN 'high'     THEN INTERVAL '1 hour'
            WHEN 'medium'   THEN INTERVAL '8 hours'
            ELSE INTERVAL '24 hours' END;
    END IF;
    RETURN NEW;
END; $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER trg_alerts_mttt BEFORE INSERT OR UPDATE ON soclite.alerts
FOR EACH ROW EXECUTE FUNCTION soclite.compute_mttt();

SELECT pg_advisory_xact_lock(hashtextextended('soclite:03-access-monitoring', 0));

CREATE TABLE IF NOT EXISTS soclite.access_logs (
    id BIGSERIAL PRIMARY KEY,
    source VARCHAR(64) NOT NULL,
    event_id VARCHAR(160) NOT NULL,
    account VARCHAR(160) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    outcome VARCHAR(12) NOT NULL CHECK (outcome IN ('success', 'failure')),
    source_ip INET,
    device_id VARCHAR(160),
    network VARCHAR(12) NOT NULL CHECK (network IN ('direct', 'vpn', 'proxy', 'unknown')),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    accuracy_km DOUBLE PRECISION,
    fingerprint CHAR(64) NOT NULL,
    score SMALLINT NOT NULL CHECK (score BETWEEN 0 AND 100),
    signals JSONB NOT NULL,
    baseline_size SMALLINT NOT NULL,
    CONSTRAINT uq_access_logs_source_event UNIQUE (source, event_id)
);
CREATE INDEX IF NOT EXISTS idx_access_logs_profile
    ON soclite.access_logs (source, account, outcome, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_access_logs_recent ON soclite.access_logs (occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS soclite.access_anomalies (
    access_log_id BIGINT PRIMARY KEY REFERENCES soclite.access_logs(id) ON DELETE CASCADE,
    alert_id BIGINT UNIQUE REFERENCES soclite.alerts(id) ON DELETE SET NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soclite.access_iocs (
    id BIGSERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reference VARCHAR(240) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

SELECT pg_advisory_xact_lock(hashtextextended('soclite:04-access-evaluation', 0));

CREATE TABLE IF NOT EXISTS soclite.access_reviews (
    access_log_id BIGINT PRIMARY KEY REFERENCES soclite.access_logs(id) ON DELETE CASCADE,
    label VARCHAR(12) NOT NULL CHECK (label IN ('expected', 'anomalous')),
    note VARCHAR(300),
    reviewed_by BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NOT NULL
);

SELECT pg_advisory_xact_lock(hashtextextended('soclite:05-access-models', 0));

CREATE TABLE IF NOT EXISTS soclite.access_model_runs (
    id BIGSERIAL PRIMARY KEY,
    requested_by BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    status VARCHAR(12) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    configuration JSONB NOT NULL,
    progress JSONB NOT NULL DEFAULT '{}'::jsonb,
    result JSONB,
    artifact JSONB,
    error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_access_model_active_run
    ON soclite.access_model_runs ((1)) WHERE status IN ('queued', 'running');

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

-- Todos los escritores reservan el siguiente código hasta confirmar el incidente.
CREATE OR REPLACE FUNCTION soclite.next_incident_code() RETURNS text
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

CREATE TABLE IF NOT EXISTS soclite.research_access_samples (
    source TEXT NOT NULL CHECK (source = 'synthetic-auth-v2'),
    event_key TEXT PRIMARY KEY,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    partition TEXT NOT NULL CHECK (partition IN ('development', 'validation', 'test')),
    label SMALLINT NOT NULL CHECK (label IN (0, 1)),
    heuristic_score SMALLINT NOT NULL,
    geo_available SMALLINT NOT NULL CHECK (geo_available IN (0, 1)),
    features DOUBLE PRECISION[] NOT NULL CHECK (array_length(features, 1) = 13)
);

CREATE TABLE IF NOT EXISTS soclite.hosted_report_files (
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
       to_regclass('soclite.research_access_samples') AS tabla_dataset;
