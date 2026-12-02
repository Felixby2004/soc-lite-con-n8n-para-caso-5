-- SOC-Lite · Instalación inicial en un proyecto Supabase dedicado.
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
CREATE EXTENSION IF NOT EXISTS btree_gin WITH SCHEMA extensions;

-- =====================================================================
-- SOC-Lite · Esquema PostgreSQL 15+  (base de datos principal)
-- Autor: Arquitectura de Soluciones · Ciberseguridad
-- Normas de referencia: ISO/IEC 27001:2022 (A.8.15, A.5.24, A.5.28),
--                        NIST CSF 2.0 (DE.AE, RS.AN, RS.MA, GV.OC)
-- Ejecutar:  psql -U soclite -d soclite -f db/schema.sql
-- =====================================================================



CREATE SCHEMA IF NOT EXISTS soclite;
SET LOCAL search_path TO soclite, extensions, public;

-- ---------------------------------------------------------------------
-- 1. TIPOS ENUMERADOS
-- ---------------------------------------------------------------------
CREATE TYPE severity_level  AS ENUM ('info','low','medium','high','critical');
CREATE TYPE alert_status    AS ENUM ('pending','enriching','triaged','escalated','closed','false_positive');
CREATE TYPE triage_verdict  AS ENUM ('true_positive','false_positive','benign','suspicious','inconclusive');
CREATE TYPE incident_status AS ENUM ('open','in_progress','contained','resolved','closed');
CREATE TYPE priority_level  AS ENUM ('p1','p2','p3','p4');
CREATE TYPE source_type     AS ENUM ('wazuh','opnsense','suricata','zeek','manual','api');
CREATE TYPE audit_result    AS ENUM ('success','failure','denied');
CREATE TYPE audit_action    AS ENUM ('LOGIN','LOGOUT','LOGIN_FAILED','CREATE','READ','UPDATE',
                                     'DELETE','EXPORT','TRIAGE_RUN','TRIAGE_FEEDBACK',
                                     'ROLE_ASSIGN','CONFIG_CHANGE');
CREATE TYPE report_format   AS ENUM ('pdf','docx','xlsx','csv');

-- ---------------------------------------------------------------------
-- 2. RBAC: usuarios, roles, permisos
-- ---------------------------------------------------------------------
CREATE TABLE users (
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
CREATE INDEX idx_users_active  ON users (is_active) WHERE deleted_at IS NULL;
CREATE INDEX idx_users_email_l ON users (lower(email));

CREATE TABLE roles (
    id           BIGSERIAL PRIMARY KEY,
    code         VARCHAR(48)  NOT NULL UNIQUE,   -- admin, soc_manager, analyst, auditor, viewer
    name         VARCHAR(96)  NOT NULL,
    description  TEXT,
    is_system    BOOLEAN      NOT NULL DEFAULT FALSE, -- no borrable
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE permissions (
    id       BIGSERIAL PRIMARY KEY,
    code     VARCHAR(64) NOT NULL UNIQUE,   -- alerts:read
    module   VARCHAR(48) NOT NULL,          -- alerts
    action   VARCHAR(48) NOT NULL,          -- read
    description TEXT
);
CREATE INDEX idx_permissions_module ON permissions (module);

CREATE TABLE user_roles (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE role_permissions (
    role_id       BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id BIGINT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE refresh_tokens (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    jti         UUID   NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    token_hash  TEXT   NOT NULL,
    issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    ip_address  INET,
    user_agent  TEXT
);
CREATE INDEX idx_refresh_user ON refresh_tokens (user_id) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------
-- 3. INVENTARIO DE ACTIVOS (contexto para el triaje)
-- ---------------------------------------------------------------------
CREATE TABLE assets (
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
CREATE INDEX idx_assets_ip ON assets (ip_address);

-- ---------------------------------------------------------------------
-- 4. ALERTAS (núcleo)
-- ---------------------------------------------------------------------
CREATE TABLE alerts (
    id                 BIGSERIAL PRIMARY KEY,
    alert_fingerprint  VARCHAR(255) NOT NULL UNIQUE,   -- clave de idempotencia
    external_id        VARCHAR(160),
    source_type        source_type  NOT NULL DEFAULT 'wazuh',
    source_name        VARCHAR(120),
    rule_id            VARCHAR(64),
    rule_level         SMALLINT,                       -- nivel crudo del SIEM (0-15 Wazuh)
    rule_description   TEXT,
    rule_groups        TEXT[] NOT NULL DEFAULT '{}',
    severity           severity_level NOT NULL DEFAULT 'medium',
    severity_raw       SMALLINT,
    status             alert_status NOT NULL DEFAULT 'pending',
    source_ip          INET,
    source_port        INTEGER,
    dest_ip            INET,
    dest_port          INTEGER,
    protocol           VARCHAR(16),
    agent_id           VARCHAR(64),
    agent_name         VARCHAR(160),
    asset_id           BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    mitre_technique    VARCHAR(24),
    mitre_tactic       VARCHAR(48),
    full_log           TEXT,
    raw_payload        JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_score         SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
    verdict            triage_verdict,
    dedup_count        INTEGER NOT NULL DEFAULT 1,
    is_suppressed      BOOLEAN NOT NULL DEFAULT FALSE,
    assigned_to        BIGINT REFERENCES users(id) ON DELETE SET NULL,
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
CREATE INDEX idx_alerts_occurred   ON alerts (occurred_at DESC);
CREATE INDEX idx_alerts_status_sev ON alerts (status, severity, occurred_at DESC);
CREATE INDEX idx_alerts_source_ip  ON alerts (source_ip);
CREATE INDEX idx_alerts_agent      ON alerts (agent_name);
CREATE INDEX idx_alerts_rule       ON alerts (rule_id);
CREATE INDEX idx_alerts_assigned   ON alerts (assigned_to) WHERE status NOT IN ('closed','false_positive');
CREATE INDEX idx_alerts_risk       ON alerts (risk_score DESC NULLS LAST);
CREATE INDEX idx_alerts_raw_gin    ON alerts USING GIN (raw_payload jsonb_path_ops);
CREATE INDEX idx_alerts_groups_gin ON alerts USING GIN (rule_groups);
CREATE INDEX idx_alerts_desc_trgm  ON alerts USING GIN (rule_description gin_trgm_ops);

COMMENT ON COLUMN alerts.alert_fingerprint IS 'sha256(source_type|rule_id|source_ip|bucket temporal) — deduplicación';

-- ---------------------------------------------------------------------
-- 5. ENRIQUECIMIENTO (IOC externos)
-- ---------------------------------------------------------------------
CREATE TABLE enrichment_data (
    id            BIGSERIAL PRIMARY KEY,
    alert_id      BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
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
CREATE INDEX idx_enrich_alert    ON enrichment_data (alert_id);
CREATE INDEX idx_enrich_indicator ON enrichment_data (indicator, indicator_type);
CREATE INDEX idx_enrich_verdict  ON enrichment_data (verdict);

-- ---------------------------------------------------------------------
-- 6. RESULTADOS DE TRIAJE (salida LLM)
-- ---------------------------------------------------------------------
CREATE TABLE triage_results (
    id                  BIGSERIAL PRIMARY KEY,
    alert_id            BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    verdict             triage_verdict NOT NULL,
    severity            severity_level NOT NULL,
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
    feedback_by         BIGINT REFERENCES users(id) ON DELETE SET NULL,
    feedback_at         TIMESTAMPTZ,
    is_current          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_triage_alert   ON triage_results (alert_id, created_at DESC);
CREATE INDEX idx_triage_verdict ON triage_results (verdict, created_at DESC);
CREATE INDEX idx_triage_model   ON triage_results (model_name, prompt_version);
CREATE UNIQUE INDEX uq_triage_current ON triage_results (alert_id) WHERE is_current;

-- ---------------------------------------------------------------------
-- 7. INCIDENTES
-- ---------------------------------------------------------------------
CREATE TABLE incidents (
    id             BIGSERIAL PRIMARY KEY,
    incident_code  VARCHAR(32) NOT NULL UNIQUE,   -- INC-2025-00088
    title          VARCHAR(255) NOT NULL,
    description    TEXT,
    status         incident_status NOT NULL DEFAULT 'open',
    priority       priority_level  NOT NULL DEFAULT 'p3',
    severity       severity_level  NOT NULL DEFAULT 'medium',
    category       VARCHAR(64),                   -- malware|intrusion|phishing|dos|insider|other
    mitre_tactics  TEXT[] NOT NULL DEFAULT '{}',
    detected_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    contained_at   TIMESTAMPTZ,
    resolved_at    TIMESTAMPTZ,
    closed_at      TIMESTAMPTZ,
    owner_id       BIGINT REFERENCES users(id) ON DELETE SET NULL,
    external_ticket_id VARCHAR(64),
    external_ticket_url TEXT,
    impact         TEXT,
    root_cause     TEXT,
    lessons_learned TEXT,
    created_by     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_incidents_status ON incidents (status, priority, detected_at DESC);

CREATE TABLE incident_alerts (
    incident_id BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id    BIGINT NOT NULL REFERENCES alerts(id)    ON DELETE CASCADE,
    linked_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    linked_by   BIGINT REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE incident_actions (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    action_type  VARCHAR(48) NOT NULL,   -- isolate_host|block_ip|reset_credentials|ticket|notify|forensics
    description  TEXT NOT NULL,
    status       VARCHAR(24) NOT NULL DEFAULT 'pending', -- pending|running|done|failed
    automated    BOOLEAN NOT NULL DEFAULT FALSE,
    performed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    result       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_incident_actions ON incident_actions (incident_id, created_at DESC);

-- ---------------------------------------------------------------------
-- 8. BITÁCORA DE AUDITORÍA (rastro inmutable)
-- ---------------------------------------------------------------------
CREATE TABLE audit_log (
    id           BIGSERIAL PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id      BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username     VARCHAR(64),                     -- desnormalizado: sobrevive al borrado
    module       VARCHAR(48) NOT NULL,            -- auth|users|roles|alerts|triage|incidents|dashboard|reports|audit|settings
    action       audit_action NOT NULL,
    entity       VARCHAR(48),
    entity_id    VARCHAR(64),
    result       audit_result NOT NULL DEFAULT 'success',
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
CREATE INDEX idx_audit_occurred ON audit_log (occurred_at DESC);
CREATE INDEX idx_audit_user     ON audit_log (user_id, occurred_at DESC);
CREATE INDEX idx_audit_module   ON audit_log (module, action, occurred_at DESC);
CREATE INDEX idx_audit_entity   ON audit_log (entity, entity_id);
CREATE INDEX idx_audit_result   ON audit_log (result) WHERE result <> 'success';

-- Regla de negocio: la bitácora no se modifica ni se borra (ISO 27001 A.8.15)
CREATE OR REPLACE RULE audit_log_no_update AS ON UPDATE TO audit_log DO INSTEAD NOTHING;
CREATE OR REPLACE RULE audit_log_no_delete AS ON DELETE TO audit_log DO INSTEAD NOTHING;

-- Función de encadenamiento de hashes (evidencia a prueba de manipulación)
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS TRIGGER AS $$
DECLARE prev_hash CHAR(64);
BEGIN
    SELECT hash_self INTO prev_hash FROM audit_log ORDER BY id DESC LIMIT 1;
    NEW.hash_prev := COALESCE(prev_hash, repeat('0', 64));
    NEW.hash_self := encode(digest(
        NEW.hash_prev || NEW.occurred_at::text || COALESCE(NEW.username,'') ||
        NEW.module || NEW.action::text || COALESCE(NEW.entity_id,'') || NEW.result::text, 'sha256'), 'hex');
    RETURN NEW;
END; $$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_chain BEFORE INSERT ON audit_log
FOR EACH ROW EXECUTE FUNCTION audit_log_chain();

-- ---------------------------------------------------------------------
-- 9. AGREGADOS PARA DASHBOARD (refresco por job nocturno / n8n)
-- ---------------------------------------------------------------------
CREATE TABLE alert_metrics_daily (
    metric_date    DATE NOT NULL,
    source_type    source_type NOT NULL,
    severity       severity_level NOT NULL,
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
CREATE INDEX idx_metrics_date ON alert_metrics_daily (metric_date DESC);

CREATE TABLE kpi_targets (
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
CREATE TABLE integrations (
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

CREATE TABLE notifications (
    id           BIGSERIAL PRIMARY KEY,
    alert_id     BIGINT REFERENCES alerts(id) ON DELETE CASCADE,
    incident_id  BIGINT REFERENCES incidents(id) ON DELETE CASCADE,
    channel      VARCHAR(24) NOT NULL,          -- slack|telegram|email|teams
    target       VARCHAR(160),
    severity     severity_level,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       VARCHAR(24) NOT NULL DEFAULT 'queued', -- queued|sent|failed
    attempts     SMALLINT NOT NULL DEFAULT 0,
    sent_at      TIMESTAMPTZ,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_notif_status ON notifications (status, created_at DESC);

CREATE TABLE generated_reports (
    id            BIGSERIAL PRIMARY KEY,
    report_type   VARCHAR(48) NOT NULL,        -- operational|management|audit
    report_format report_format NOT NULL,
    title         VARCHAR(255) NOT NULL,
    period_from   TIMESTAMPTZ,
    period_to     TIMESTAMPTZ,
    file_path     TEXT NOT NULL,
    file_size     BIGINT,
    checksum_sha256 CHAR(64),
    parameters    JSONB NOT NULL DEFAULT '{}'::jsonb,
    requested_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    status        VARCHAR(24) NOT NULL DEFAULT 'completed',
    error         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ
);
CREATE INDEX idx_reports_type ON generated_reports (report_type, created_at DESC);

-- ---------------------------------------------------------------------
-- 11. VISTAS DE APOYO (dashboard y reportes)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW v_alert_triage AS
SELECT a.id, a.alert_fingerprint, a.source_type, a.rule_id, a.rule_description,
       a.severity AS severity_siem, t.severity AS severity_llm, a.status, a.risk_score,
       t.verdict, t.confidence, t.summary, t.model_name, t.prompt_version,
       a.source_ip, a.agent_name, a.occurred_at, a.triaged_at, a.mttt_seconds,
       a.assigned_to, t.human_feedback
FROM alerts a
LEFT JOIN triage_results t ON t.alert_id = a.id AND t.is_current
WHERE a.deleted_at IS NULL;

CREATE OR REPLACE VIEW v_fp_rate_by_rule AS
SELECT a.rule_id,
       a.rule_description,
       count(*)                                             AS total,
       count(*) FILTER (WHERE t.verdict = 'false_positive')  AS fp,
       round(100.0 * count(*) FILTER (WHERE t.verdict = 'false_positive') / NULLIF(count(*),0), 2) AS fp_pct,
       round(avg(a.mttt_seconds), 1)                        AS mttt_avg_sec
FROM alerts a
JOIN triage_results t ON t.alert_id = a.id AND t.is_current
WHERE a.deleted_at IS NULL
GROUP BY a.rule_id, a.rule_description
ORDER BY total DESC;

CREATE OR REPLACE VIEW v_mttt_daily AS
SELECT date_trunc('day', occurred_at)::date AS dia,
       severity,
       count(*)                     AS n,
       round(avg(mttt_seconds))     AS mttt_avg_sec,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY mttt_seconds) AS mttt_p95_sec
FROM alerts
WHERE deleted_at IS NULL AND mttt_seconds IS NOT NULL
GROUP BY 1, 2
ORDER BY 1 DESC;

CREATE OR REPLACE VIEW v_analyst_workload AS
SELECT u.id AS user_id, u.username, u.full_name,
       count(a.id) FILTER (WHERE a.status IN ('pending','enriching','triaged')) AS abiertas,
       count(a.id) FILTER (WHERE a.status = 'escalated') AS escaladas,
       count(a.id) FILTER (WHERE a.status IN ('closed','false_positive')) AS cerradas,
       round(avg(a.mttt_seconds)) AS mttt_promedio
FROM users u
LEFT JOIN alerts a ON a.assigned_to = u.id AND a.deleted_at IS NULL
WHERE u.deleted_at IS NULL
GROUP BY u.id, u.username, u.full_name
ORDER BY abiertas DESC;

-- ---------------------------------------------------------------------
-- 12. TRIGGERS DE MANTENIMIENTO
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION touch_updated_at() RETURNS TRIGGER AS $$
BEGIN NEW.updated_at := now(); RETURN NEW; END; $$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','assets','alerts','incidents'] LOOP
    EXECUTE format('CREATE TRIGGER trg_touch_%1$s BEFORE UPDATE ON %1$s
                    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();', t);
  END LOOP;
END $$;

-- Cálculo automático de MTTT y SLA al pasar a estado triaged
CREATE OR REPLACE FUNCTION compute_mttt() RETURNS TRIGGER AS $$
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

CREATE TRIGGER trg_alerts_mttt BEFORE INSERT OR UPDATE ON alerts
FOR EACH ROW EXECUTE FUNCTION compute_mttt();

-- =====================================================================
-- SOC-Lite · Datos semilla (seed) — idempotente
-- Ejecutar: psql -U soclite -d soclite -f db/seed.sql
-- Credenciales demo (CAMBIAR EN PRODUCCIÓN):
--   admin / Admin123!     soc_manager / Manager123!
--   analista1 / Analyst123!   auditor1 / Audit123!   visor1 / Viewer123!
-- =====================================================================
SET LOCAL search_path TO soclite, extensions, public;

-- ---------------------------------------------------------------------
-- 1. PERMISOS (catálogo módulo:acción)
-- ---------------------------------------------------------------------
INSERT INTO permissions (code, module, action, description) VALUES
 ('dashboard:read','dashboard','read','Ver dashboard y métricas'),
 ('alerts:read','alerts','read','Consultar alertas'),
 ('alerts:write','alerts','write','Actualizar/asignar alertas'),
 ('alerts:delete','alerts','delete','Eliminar alertas'),
 ('triage:read','triage','read','Ver resultados de triaje'),
 ('triage:run','triage','run','Ejecutar triaje con LLM'),
 ('incidents:read','incidents','read','Consultar incidentes'),
 ('incidents:write','incidents','write','Gestionar incidentes'),
 ('assets:read','assets','read','Consultar inventario de activos'),
 ('assets:write','assets','write','Gestionar activos'),
 ('reports:read','reports','read','Ver reportes'),
 ('reports:export','reports','export','Exportar reportes PDF/Word/Excel'),
 ('users:read','users','read','Consultar usuarios'),
 ('users:write','users','write','Crear/editar usuarios'),
 ('users:delete','users','delete','Desactivar usuarios'),
 ('roles:read','roles','read','Consultar roles y permisos'),
 ('roles:write','roles','write','Crear/editar roles'),
 ('roles:delete','roles','delete','Eliminar roles'),
 ('audit:read','audit','read','Consultar bitácora de auditoría'),
 ('audit:export','audit','export','Exportar bitácora'),
 ('settings:read','settings','read','Ver configuración e integraciones'),
 ('settings:write','settings','write','Modificar configuración e integraciones')
ON CONFLICT (code) DO NOTHING;

-- ---------------------------------------------------------------------
-- 2. ROLES
-- ---------------------------------------------------------------------
INSERT INTO roles (code, name, description, is_system) VALUES
 ('admin','Administrador','Control total del sistema y la configuración', TRUE),
 ('soc_manager','Jefe de SOC','Supervisión, métricas, reportes y gestión de incidentes', TRUE),
 ('analyst','Analista SOC','Triaje, gestión de alertas e incidentes', TRUE),
 ('auditor','Auditor','Acceso de solo lectura a bitácora y reportes', TRUE),
 ('viewer','Consulta','Solo lectura del dashboard y alertas', TRUE)
ON CONFLICT (code) DO NOTHING;

-- admin: todos los permisos
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN permissions p WHERE r.code = 'admin'
ON CONFLICT DO NOTHING;

-- soc_manager
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.code IN (
 'dashboard:read','alerts:read','alerts:write','triage:read','triage:run','incidents:read',
 'incidents:write','assets:read','assets:write','reports:read','reports:export',
 'users:read','roles:read','audit:read','audit:export','settings:read')
WHERE r.code = 'soc_manager' ON CONFLICT DO NOTHING;

-- analyst
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.code IN (
 'dashboard:read','alerts:read','alerts:write','triage:read','triage:run','incidents:read',
 'incidents:write','assets:read','reports:read')
WHERE r.code = 'analyst' ON CONFLICT DO NOTHING;

-- auditor
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.code IN (
 'dashboard:read','alerts:read','triage:read','incidents:read','reports:read',
 'audit:read','audit:export','users:read','roles:read')
WHERE r.code = 'auditor' ON CONFLICT DO NOTHING;

-- viewer
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.code IN ('dashboard:read','alerts:read','triage:read')
WHERE r.code = 'viewer' ON CONFLICT DO NOTHING;


SET LOCAL search_path TO soclite, extensions, public;
SELECT pg_advisory_xact_lock(hashtextextended('soclite:03-access-monitoring', 0));

CREATE TABLE IF NOT EXISTS access_logs (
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
    ON access_logs (source, account, outcome, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_access_logs_recent ON access_logs (occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS access_anomalies (
    access_log_id BIGINT PRIMARY KEY REFERENCES access_logs(id) ON DELETE CASCADE,
    alert_id BIGINT UNIQUE REFERENCES alerts(id) ON DELETE SET NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS access_iocs (
    id BIGSERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reference VARCHAR(240) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

WITH new_permissions AS (
    INSERT INTO permissions (code, module, action, description) VALUES
        ('access:read', 'access', 'read', 'Consultar accesos, perfiles, anomalías e indicadores IP'),
        ('access:write', 'access', 'write', 'Importar eventos de acceso y cargar la demostración'),
        ('access:ioc', 'access', 'ioc', 'Gestionar indicadores IP y su vigencia')
    ON CONFLICT (code) DO NOTHING
    RETURNING id, code
)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r CROSS JOIN new_permissions p
WHERE r.code IN ('admin', 'soc_manager')
   OR (r.code = 'analyst' AND p.code IN ('access:read', 'access:write'))
ON CONFLICT DO NOTHING;

SET LOCAL search_path TO soclite, extensions, public;
SELECT pg_advisory_xact_lock(hashtextextended('soclite:04-access-evaluation', 0));

CREATE TABLE IF NOT EXISTS access_reviews (
    access_log_id BIGINT PRIMARY KEY REFERENCES access_logs(id) ON DELETE CASCADE,
    label VARCHAR(12) NOT NULL CHECK (label IN ('expected', 'anomalous')),
    note VARCHAR(300),
    reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NOT NULL
);

WITH new_permission AS (
    INSERT INTO permissions (code, module, action, description)
    VALUES ('access:review', 'access', 'review', 'Validar eventos de acceso para medir la detección')
    ON CONFLICT (code) DO NOTHING
    RETURNING id
)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN new_permission p
WHERE r.code IN ('admin', 'soc_manager', 'analyst')
ON CONFLICT DO NOTHING;

SET LOCAL search_path TO soclite, extensions, public;
SELECT pg_advisory_xact_lock(hashtextextended('soclite:05-access-models', 0));

CREATE TABLE IF NOT EXISTS access_model_runs (
    id BIGSERIAL PRIMARY KEY,
    requested_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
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
    ON access_model_runs ((1)) WHERE status IN ('queued', 'running');

WITH new_permission AS (
    INSERT INTO permissions (code, module, action, description)
    VALUES ('access:train', 'access', 'train', 'Entrenar modelos y ejecutar estudios de Optuna')
    ON CONFLICT (code) DO NOTHING
    RETURNING id
)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN new_permission p
WHERE r.code IN ('admin', 'soc_manager')
ON CONFLICT DO NOTHING;

SET LOCAL search_path TO soclite, extensions, public;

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
ALTER FUNCTION audit_log_chain() SET search_path TO soclite, extensions, public;

SET LOCAL search_path TO soclite, extensions, public;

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

CREATE TABLE soclite.research_access_samples (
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
  ('synthetic-auth-v2', 'synthetic:0:0', '2025-01-01T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:0:1', '2025-01-01T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:0:2', '2025-01-01T04:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:0:3', '2025-01-01T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:4', '2025-01-01T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:0:5', '2025-01-01T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:6', '2025-01-01T12:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.39, 1.0, 1.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:7', '2025-01-01T14:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 1.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:8', '2025-01-01T16:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.52, 0.0, 1.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:9', '2025-01-01T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.18, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:0:10', '2025-01-01T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.22, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:0:11', '2025-01-01T22:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.44, 0.0, 0.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:0', '2025-01-02T00:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:1', '2025-01-02T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:1:2', '2025-01-02T04:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:1:3', '2025-01-02T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:4', '2025-01-02T08:00:00+00:00', 'development', 0, 85, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 1.0, 1.0, 1.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:1:5', '2025-01-02T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.18, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:6', '2025-01-02T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:7', '2025-01-02T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:8', '2025-01-02T16:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.31, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:9', '2025-01-02T18:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:1:10', '2025-01-02T20:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:1:11', '2025-01-02T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:0', '2025-01-03T00:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.37, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:1', '2025-01-03T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:2:2', '2025-01-03T04:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 1.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:2:3', '2025-01-03T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.43, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:4', '2025-01-03T08:00:00+00:00', 'development', 1, 80, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.3, 1.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:5', '2025-01-03T10:00:00+00:00', 'development', 1, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.69, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:6', '2025-01-03T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:2:7', '2025-01-03T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:8', '2025-01-03T16:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:9', '2025-01-03T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:2:10', '2025-01-03T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:2:11', '2025-01-03T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:0', '2025-01-04T00:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:1', '2025-01-04T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:2', '2025-01-04T04:00:00+00:00', 'development', 0, 50, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.66, 0.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:3:3', '2025-01-04T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:4', '2025-01-04T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:5', '2025-01-04T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:3:6', '2025-01-04T12:00:00+00:00', 'development', 1, 35, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:3:7', '2025-01-04T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.68, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:8', '2025-01-04T16:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.49, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:9', '2025-01-04T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:3:10', '2025-01-04T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:3:11', '2025-01-04T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:0', '2025-01-05T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:1', '2025-01-05T02:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 1.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:2', '2025-01-05T04:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:3', '2025-01-05T06:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 1.0, 1.0, 1.0, 1.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:4', '2025-01-05T08:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:5', '2025-01-05T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:6', '2025-01-05T12:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.32, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:7', '2025-01-05T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:8', '2025-01-05T16:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.54, 1.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:4:9', '2025-01-05T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:10', '2025-01-05T20:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:4:11', '2025-01-05T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:0', '2025-01-06T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:1', '2025-01-06T02:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.05, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:2', '2025-01-06T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 0.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:3', '2025-01-06T06:00:00+00:00', 'development', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 1.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:4', '2025-01-06T08:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.72, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:5', '2025-01-06T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:5:6', '2025-01-06T12:00:00+00:00', 'development', 0, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:7', '2025-01-06T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:8', '2025-01-06T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.35, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:5:9', '2025-01-06T18:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:10', '2025-01-06T20:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.52, 1.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:5:11', '2025-01-06T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:6:0', '2025-01-07T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:1', '2025-01-07T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:2', '2025-01-07T04:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:3', '2025-01-07T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.44, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:4', '2025-01-07T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:5', '2025-01-07T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:6', '2025-01-07T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:7', '2025-01-07T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.55, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:8', '2025-01-07T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:6:9', '2025-01-07T18:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:6:10', '2025-01-07T20:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:6:11', '2025-01-07T22:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:0', '2025-01-08T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.43, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:1', '2025-01-08T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:2', '2025-01-08T04:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 1.0, 1.0, 1.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:3', '2025-01-08T06:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.45, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:4', '2025-01-08T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:5', '2025-01-08T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:6', '2025-01-08T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:7:7', '2025-01-08T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.09, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:8', '2025-01-08T16:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:9', '2025-01-08T18:00:00+00:00', 'development', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.17, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:10', '2025-01-08T20:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.51, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:7:11', '2025-01-08T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:0', '2025-01-09T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:1', '2025-01-09T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:8:2', '2025-01-09T04:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.12, 0.0, 1.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:3', '2025-01-09T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:4', '2025-01-09T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:5', '2025-01-09T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:6', '2025-01-09T12:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:7', '2025-01-09T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:8:8', '2025-01-09T16:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.17, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:9', '2025-01-09T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.54, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:10', '2025-01-09T20:00:00+00:00', 'development', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.06, 0.0, 1.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:8:11', '2025-01-09T22:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 1.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:0', '2025-01-10T00:00:00+00:00', 'development', 1, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.59, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:1', '2025-01-10T02:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.05, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:2', '2025-01-10T04:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:3', '2025-01-10T06:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:4', '2025-01-10T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:9:5', '2025-01-10T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.39, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:6', '2025-01-10T12:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:7', '2025-01-10T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:9:8', '2025-01-10T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:9', '2025-01-10T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.06, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:10', '2025-01-10T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:9:11', '2025-01-10T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:0', '2025-01-11T00:00:00+00:00', 'development', 1, 95, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:10:1', '2025-01-11T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:2', '2025-01-11T04:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:3', '2025-01-11T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.56, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:10:4', '2025-01-11T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:10:5', '2025-01-11T10:00:00+00:00', 'development', 1, 50, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:10:6', '2025-01-11T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:7', '2025-01-11T14:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:8', '2025-01-11T16:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:9', '2025-01-11T18:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.39, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:10:10', '2025-01-11T20:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.72, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:10:11', '2025-01-11T22:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:0', '2025-01-12T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:1', '2025-01-12T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:2', '2025-01-12T04:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:3', '2025-01-12T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.62, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:4', '2025-01-12T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:5', '2025-01-12T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:6', '2025-01-12T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.54, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:7', '2025-01-12T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:8', '2025-01-12T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.5, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:9', '2025-01-12T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:10', '2025-01-12T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:11:11', '2025-01-12T22:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:0', '2025-01-13T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:12:1', '2025-01-13T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:2', '2025-01-13T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:3', '2025-01-13T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:4', '2025-01-13T08:00:00+00:00', 'development', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 1.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:5', '2025-01-13T10:00:00+00:00', 'development', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 1.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:6', '2025-01-13T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:12:7', '2025-01-13T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.2, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:8', '2025-01-13T16:00:00+00:00', 'development', 1, 90, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:12:9', '2025-01-13T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:10', '2025-01-13T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:12:11', '2025-01-13T22:00:00+00:00', 'development', 1, 50, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:13:0', '2025-01-14T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.68, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:13:1', '2025-01-14T02:00:00+00:00', 'development', 1, 95, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:13:2', '2025-01-14T04:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 0.0, 1.0, 0.0, 0.31, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:3', '2025-01-14T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:4', '2025-01-14T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:13:5', '2025-01-14T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:6', '2025-01-14T12:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 1.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:7', '2025-01-14T14:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.29, 0.0, 1.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:8', '2025-01-14T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:9', '2025-01-14T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:10', '2025-01-14T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:13:11', '2025-01-14T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:0', '2025-01-15T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:1', '2025-01-15T02:00:00+00:00', 'development', 0, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.2, 0.0, 0.0, 1.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:2', '2025-01-15T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:3', '2025-01-15T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:4', '2025-01-15T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.18, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:14:5', '2025-01-15T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:14:6', '2025-01-15T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:7', '2025-01-15T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:8', '2025-01-15T16:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:9', '2025-01-15T18:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:10', '2025-01-15T20:00:00+00:00', 'development', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.6, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:14:11', '2025-01-15T22:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:0', '2025-01-16T00:00:00+00:00', 'development', 1, 80, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.04, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:1', '2025-01-16T02:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:15:2', '2025-01-16T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:3', '2025-01-16T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:4', '2025-01-16T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:5', '2025-01-16T10:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.37, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:6', '2025-01-16T12:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:7', '2025-01-16T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:8', '2025-01-16T16:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:9', '2025-01-16T18:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:10', '2025-01-16T20:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:15:11', '2025-01-16T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:0', '2025-01-17T00:00:00+00:00', 'development', 0, 35, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:16:1', '2025-01-17T02:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.4, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:2', '2025-01-17T04:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:3', '2025-01-17T06:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 1.0, 1.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:4', '2025-01-17T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:5', '2025-01-17T10:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:16:6', '2025-01-17T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:16:7', '2025-01-17T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:16:8', '2025-01-17T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:9', '2025-01-17T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.74, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:10', '2025-01-17T20:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.18, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:16:11', '2025-01-17T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:0', '2025-01-18T00:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:1', '2025-01-18T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:17:2', '2025-01-18T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:3', '2025-01-18T06:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:4', '2025-01-18T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:17:5', '2025-01-18T10:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.15, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:6', '2025-01-18T12:00:00+00:00', 'development', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.25, 0.0, 1.0, 1.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:7', '2025-01-18T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.37, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:17:8', '2025-01-18T16:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.47, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:9', '2025-01-18T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:17:10', '2025-01-18T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:17:11', '2025-01-18T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:18:0', '2025-01-19T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:1', '2025-01-19T02:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:2', '2025-01-19T04:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:3', '2025-01-19T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:4', '2025-01-19T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:5', '2025-01-19T10:00:00+00:00', 'development', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 1.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:6', '2025-01-19T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:7', '2025-01-19T14:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 1.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:8', '2025-01-19T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:9', '2025-01-19T18:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:18:10', '2025-01-19T20:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:18:11', '2025-01-19T22:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:0', '2025-01-20T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:1', '2025-01-20T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:2', '2025-01-20T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:3', '2025-01-20T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:4', '2025-01-20T08:00:00+00:00', 'development', 1, 85, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.2, 0.0, 1.0, 1.0, 1.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:19:5', '2025-01-20T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.15, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:6', '2025-01-20T12:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 1.0, 1.0, 1.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:7', '2025-01-20T14:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:8', '2025-01-20T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:19:9', '2025-01-20T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:19:10', '2025-01-20T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.16, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:19:11', '2025-01-20T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:0', '2025-01-21T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:1', '2025-01-21T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:2', '2025-01-21T04:00:00+00:00', 'development', 1, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.03, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:3', '2025-01-21T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:4', '2025-01-21T08:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 1.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:5', '2025-01-21T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.51, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:6', '2025-01-21T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:7', '2025-01-21T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:8', '2025-01-21T16:00:00+00:00', 'development', 0, 65, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 0.0, 1.0, 1.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:20:9', '2025-01-21T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:10', '2025-01-21T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:20:11', '2025-01-21T22:00:00+00:00', 'development', 1, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.67, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:0', '2025-01-22T00:00:00+00:00', 'development', 0, 85, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:21:1', '2025-01-22T02:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:2', '2025-01-22T04:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.18, 1.0, 1.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:21:3', '2025-01-22T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:4', '2025-01-22T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:5', '2025-01-22T10:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:6', '2025-01-22T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:7', '2025-01-22T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.61, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:8', '2025-01-22T16:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.59, 1.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:21:9', '2025-01-22T18:00:00+00:00', 'development', 1, 55, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:21:10', '2025-01-22T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:21:11', '2025-01-22T22:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:0', '2025-01-23T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:1', '2025-01-23T02:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.39, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:2', '2025-01-23T04:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.25, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:3', '2025-01-23T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 0.0, 0.26, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:4', '2025-01-23T08:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.06, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:5', '2025-01-23T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:6', '2025-01-23T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.35, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:22:7', '2025-01-23T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:8', '2025-01-23T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:9', '2025-01-23T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.22, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:10', '2025-01-23T20:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:22:11', '2025-01-23T22:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 1.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:0', '2025-01-24T00:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.43, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:1', '2025-01-24T02:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:2', '2025-01-24T04:00:00+00:00', 'development', 0, 65, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 1.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:3', '2025-01-24T06:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 1.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:4', '2025-01-24T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:5', '2025-01-24T10:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.26, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:6', '2025-01-24T12:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 1.0, 1.0, 1.0, 1.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:23:7', '2025-01-24T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:8', '2025-01-24T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.29, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:23:9', '2025-01-24T18:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:10', '2025-01-24T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:23:11', '2025-01-24T22:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.29, 0.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:0', '2025-01-25T00:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:1', '2025-01-25T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:2', '2025-01-25T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:3', '2025-01-25T06:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.21, 0.0, 0.0, 0.0, 1.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:4', '2025-01-25T08:00:00+00:00', 'development', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 1.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:5', '2025-01-25T10:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.29, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:6', '2025-01-25T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:7', '2025-01-25T14:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:8', '2025-01-25T16:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.49, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:24:9', '2025-01-25T18:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:24:10', '2025-01-25T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:24:11', '2025-01-25T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:25:0', '2025-01-26T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.21, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:1', '2025-01-26T02:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:2', '2025-01-26T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:3', '2025-01-26T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:4', '2025-01-26T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:5', '2025-01-26T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:25:6', '2025-01-26T12:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:7', '2025-01-26T14:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.54, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:25:8', '2025-01-26T16:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:9', '2025-01-26T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:10', '2025-01-26T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:25:11', '2025-01-26T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:26:0', '2025-01-27T00:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:1', '2025-01-27T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.05, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:2', '2025-01-27T04:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.1, 0.0, 1.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:3', '2025-01-27T06:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.11, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:4', '2025-01-27T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.31, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:5', '2025-01-27T10:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:6', '2025-01-27T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:7', '2025-01-27T14:00:00+00:00', 'development', 0, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.43, 0.0, 0.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:8', '2025-01-27T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:9', '2025-01-27T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:26:10', '2025-01-27T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:26:11', '2025-01-27T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:0', '2025-01-28T00:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:1', '2025-01-28T02:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.14, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:2', '2025-01-28T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:3', '2025-01-28T06:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:4', '2025-01-28T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:5', '2025-01-28T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 0.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:27:6', '2025-01-28T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:7', '2025-01-28T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:27:8', '2025-01-28T16:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.37, 1.0, 0.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:9', '2025-01-28T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:10', '2025-01-28T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:27:11', '2025-01-28T22:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 1.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:0', '2025-01-29T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:1', '2025-01-29T02:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.53, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:2', '2025-01-29T04:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:28:3', '2025-01-29T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:4', '2025-01-29T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:5', '2025-01-29T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:28:6', '2025-01-29T12:00:00+00:00', 'development', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 0.0, 1.0, 1.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:7', '2025-01-29T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:8', '2025-01-29T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.65, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:9', '2025-01-29T18:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 1.0, 0.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:28:10', '2025-01-29T20:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:28:11', '2025-01-29T22:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.66, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:29:0', '2025-01-30T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:1', '2025-01-30T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:29:2', '2025-01-30T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:3', '2025-01-30T06:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 1.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:4', '2025-01-30T08:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:5', '2025-01-30T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:6', '2025-01-30T12:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:7', '2025-01-30T14:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:29:8', '2025-01-30T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:29:9', '2025-01-30T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.3, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:10', '2025-01-30T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:29:11', '2025-01-30T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:0', '2025-01-31T00:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:1', '2025-01-31T02:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.59, 1.0, 1.0, 1.0, 1.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:30:2', '2025-01-31T04:00:00+00:00', 'development', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:30:3', '2025-01-31T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:4', '2025-01-31T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:5', '2025-01-31T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:6', '2025-01-31T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:7', '2025-01-31T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:8', '2025-01-31T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:30:9', '2025-01-31T18:00:00+00:00', 'development', 1, 50, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.11, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:30:10', '2025-01-31T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:30:11', '2025-01-31T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:0', '2025-02-01T00:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:1', '2025-02-01T02:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.66, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:2', '2025-02-01T04:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:3', '2025-02-01T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:4', '2025-02-01T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:5', '2025-02-01T10:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:6', '2025-02-01T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:7', '2025-02-01T14:00:00+00:00', 'development', 0, 35, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 1.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:31:8', '2025-02-01T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:9', '2025-02-01T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:31:10', '2025-02-01T20:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 1.0, 1.0, 1.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:31:11', '2025-02-01T22:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 1.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:0', '2025-02-02T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:1', '2025-02-02T02:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.64, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:2', '2025-02-02T04:00:00+00:00', 'development', 1, 60, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:32:3', '2025-02-02T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.13, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:4', '2025-02-02T08:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:5', '2025-02-02T10:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.25, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:32:6', '2025-02-02T12:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:7', '2025-02-02T14:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:32:8', '2025-02-02T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:9', '2025-02-02T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:32:10', '2025-02-02T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.57, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:32:11', '2025-02-02T22:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 1.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:0', '2025-02-03T00:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:1', '2025-02-03T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:2', '2025-02-03T04:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.06, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:3', '2025-02-03T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:4', '2025-02-03T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:5', '2025-02-03T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:33:6', '2025-02-03T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:7', '2025-02-03T14:00:00+00:00', 'development', 1, 50, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 1.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:33:8', '2025-02-03T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.31, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:33:9', '2025-02-03T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:33:10', '2025-02-03T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:33:11', '2025-02-03T22:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:0', '2025-02-04T00:00:00+00:00', 'development', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.51, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:1', '2025-02-04T02:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:2', '2025-02-04T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:3', '2025-02-04T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.26, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:4', '2025-02-04T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:5', '2025-02-04T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:6', '2025-02-04T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:7', '2025-02-04T14:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.29, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:8', '2025-02-04T16:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:9', '2025-02-04T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 1.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:34:10', '2025-02-04T20:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:34:11', '2025-02-04T22:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:35:0', '2025-02-05T00:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.53, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:35:1', '2025-02-05T02:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:2', '2025-02-05T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:3', '2025-02-05T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:4', '2025-02-05T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:5', '2025-02-05T10:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.44, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:6', '2025-02-05T12:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:35:7', '2025-02-05T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:8', '2025-02-05T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:35:9', '2025-02-05T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.37, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:35:10', '2025-02-05T20:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.16, 1.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:35:11', '2025-02-05T22:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:36:0', '2025-02-06T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:1', '2025-02-06T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:36:2', '2025-02-06T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:3', '2025-02-06T06:00:00+00:00', 'development', 1, 0, 0, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.06, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:36:4', '2025-02-06T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 0.0, 0.0, 1.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:5', '2025-02-06T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:6', '2025-02-06T12:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 1.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:7', '2025-02-06T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:8', '2025-02-06T16:00:00+00:00', 'development', 1, 65, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.26, 0.0, 0.0, 1.0, 1.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:36:9', '2025-02-06T18:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.45, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:10', '2025-02-06T20:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 1.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:36:11', '2025-02-06T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:0', '2025-02-07T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:1', '2025-02-07T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:2', '2025-02-07T04:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.07, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:3', '2025-02-07T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:4', '2025-02-07T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:5', '2025-02-07T10:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:6', '2025-02-07T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.32, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:37:7', '2025-02-07T14:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 1.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:37:8', '2025-02-07T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:9', '2025-02-07T18:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:10', '2025-02-07T20:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.2, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:37:11', '2025-02-07T22:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 1.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:38:0', '2025-02-08T00:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.73, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:1', '2025-02-08T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:2', '2025-02-08T04:00:00+00:00', 'development', 0, 95, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:3', '2025-02-08T06:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:38:4', '2025-02-08T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:38:5', '2025-02-08T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:38:6', '2025-02-08T12:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:7', '2025-02-08T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:8', '2025-02-08T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:9', '2025-02-08T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:10', '2025-02-08T20:00:00+00:00', 'development', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 1.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:38:11', '2025-02-08T22:00:00+00:00', 'development', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.47, 0.0, 1.0, 1.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:0', '2025-02-09T00:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:39:1', '2025-02-09T02:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:2', '2025-02-09T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:3', '2025-02-09T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:39:4', '2025-02-09T08:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:5', '2025-02-09T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:39:6', '2025-02-09T12:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:7', '2025-02-09T14:00:00+00:00', 'development', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:8', '2025-02-09T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:9', '2025-02-09T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:10', '2025-02-09T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:39:11', '2025-02-09T22:00:00+00:00', 'development', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.58, 1.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:0', '2025-02-10T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:1', '2025-02-10T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:2', '2025-02-10T04:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:3', '2025-02-10T06:00:00+00:00', 'development', 1, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:40:4', '2025-02-10T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.21, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:5', '2025-02-10T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:6', '2025-02-10T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:7', '2025-02-10T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:8', '2025-02-10T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:40:9', '2025-02-10T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:10', '2025-02-10T20:00:00+00:00', 'development', 1, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:40:11', '2025-02-10T22:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.05, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:0', '2025-02-11T00:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:1', '2025-02-11T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:2', '2025-02-11T04:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:41:3', '2025-02-11T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:41:4', '2025-02-11T08:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:5', '2025-02-11T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:6', '2025-02-11T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:7', '2025-02-11T14:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 1.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:8', '2025-02-11T16:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:9', '2025-02-11T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:41:10', '2025-02-11T20:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:41:11', '2025-02-11T22:00:00+00:00', 'development', 0, 35, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.32, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:42:0', '2025-02-12T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:1', '2025-02-12T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.47, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:2', '2025-02-12T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:3', '2025-02-12T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:4', '2025-02-12T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:5', '2025-02-12T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:6', '2025-02-12T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.26, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:7', '2025-02-12T14:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:8', '2025-02-12T16:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 1.0, 1.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:9', '2025-02-12T18:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.68, 0.0, 0.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:10', '2025-02-12T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:42:11', '2025-02-12T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:0', '2025-02-13T00:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:1', '2025-02-13T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.43, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:2', '2025-02-13T04:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:3', '2025-02-13T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:4', '2025-02-13T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:5', '2025-02-13T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:6', '2025-02-13T12:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.22, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:7', '2025-02-13T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:8', '2025-02-13T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:9', '2025-02-13T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.58, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:43:10', '2025-02-13T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:43:11', '2025-02-13T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:0', '2025-02-14T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:1', '2025-02-14T02:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:2', '2025-02-14T04:00:00+00:00', 'development', 1, 65, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 1.0, 1.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:44:3', '2025-02-14T06:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:4', '2025-02-14T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:5', '2025-02-14T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:6', '2025-02-14T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:7', '2025-02-14T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:8', '2025-02-14T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:9', '2025-02-14T18:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.73, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:10', '2025-02-14T20:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.44, 1.0, 0.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:44:11', '2025-02-14T22:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:0', '2025-02-15T00:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.38, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:1', '2025-02-15T02:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:2', '2025-02-15T04:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:3', '2025-02-15T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:4', '2025-02-15T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:5', '2025-02-15T10:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:6', '2025-02-15T12:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:45:7', '2025-02-15T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:8', '2025-02-15T16:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:9', '2025-02-15T18:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.25, 0.0, 1.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:45:10', '2025-02-15T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:45:11', '2025-02-15T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:0', '2025-02-16T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:1', '2025-02-16T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:2', '2025-02-16T04:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:3', '2025-02-16T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:4', '2025-02-16T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:5', '2025-02-16T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:6', '2025-02-16T12:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 1.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:7', '2025-02-16T14:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.34, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:8', '2025-02-16T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:9', '2025-02-16T18:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:46:10', '2025-02-16T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:46:11', '2025-02-16T22:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:0', '2025-02-17T00:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.06, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:1', '2025-02-17T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.48, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:2', '2025-02-17T04:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.03, 0.0, 1.0, 1.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:3', '2025-02-17T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:4', '2025-02-17T08:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.42, 0.0, 1.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:5', '2025-02-17T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:6', '2025-02-17T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:7', '2025-02-17T14:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:8', '2025-02-17T16:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:9', '2025-02-17T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.34, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:10', '2025-02-17T20:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.11, 0.0, 0.0, 1.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:47:11', '2025-02-17T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.42, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:0', '2025-02-18T00:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.62, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:1', '2025-02-18T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:2', '2025-02-18T04:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:3', '2025-02-18T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:4', '2025-02-18T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:5', '2025-02-18T10:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:6', '2025-02-18T12:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 0.0, 0.0, 0.0, 1.0, 0.04, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:7', '2025-02-18T14:00:00+00:00', 'development', 1, 80, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 1.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:48:8', '2025-02-18T16:00:00+00:00', 'development', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:9', '2025-02-18T18:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.4, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:10', '2025-02-18T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.18, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:48:11', '2025-02-18T22:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:0', '2025-02-19T00:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:1', '2025-02-19T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:49:2', '2025-02-19T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:3', '2025-02-19T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:4', '2025-02-19T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:5', '2025-02-19T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.49, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:6', '2025-02-19T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:7', '2025-02-19T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:8', '2025-02-19T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:9', '2025-02-19T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:10', '2025-02-19T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:49:11', '2025-02-19T22:00:00+00:00', 'development', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.12, 0.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:0', '2025-02-20T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.67, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:50:1', '2025-02-20T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:2', '2025-02-20T04:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:3', '2025-02-20T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 0.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:50:4', '2025-02-20T08:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:5', '2025-02-20T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:6', '2025-02-20T12:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:7', '2025-02-20T14:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:8', '2025-02-20T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:9', '2025-02-20T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:50:10', '2025-02-20T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:50:11', '2025-02-20T22:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:0', '2025-02-21T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:1', '2025-02-21T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:2', '2025-02-21T04:00:00+00:00', 'development', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 1.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:3', '2025-02-21T06:00:00+00:00', 'development', 1, 95, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 1.0, 0.0, 0.0, 1.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:51:4', '2025-02-21T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:5', '2025-02-21T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:6', '2025-02-21T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:7', '2025-02-21T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:8', '2025-02-21T16:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 1.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:51:9', '2025-02-21T18:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:51:10', '2025-02-21T20:00:00+00:00', 'development', 0, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 1.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:51:11', '2025-02-21T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:0', '2025-02-22T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.51, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:1', '2025-02-22T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:2', '2025-02-22T04:00:00+00:00', 'development', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:3', '2025-02-22T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:4', '2025-02-22T08:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:5', '2025-02-22T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:6', '2025-02-22T12:00:00+00:00', 'development', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.16, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:7', '2025-02-22T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:52:8', '2025-02-22T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:9', '2025-02-22T18:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:52:10', '2025-02-22T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:52:11', '2025-02-22T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:0', '2025-02-23T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:1', '2025-02-23T02:00:00+00:00', 'development', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:2', '2025-02-23T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:3', '2025-02-23T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:4', '2025-02-23T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:5', '2025-02-23T10:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.31, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:6', '2025-02-23T12:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:7', '2025-02-23T14:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:8', '2025-02-23T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.37, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:9', '2025-02-23T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 1.0, 0.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:10', '2025-02-23T20:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.31, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:53:11', '2025-02-23T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:0', '2025-02-24T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:1', '2025-02-24T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:2', '2025-02-24T04:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.18, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:54:3', '2025-02-24T06:00:00+00:00', 'development', 1, 60, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.43, 1.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:54:4', '2025-02-24T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:5', '2025-02-24T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.68, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:6', '2025-02-24T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:7', '2025-02-24T14:00:00+00:00', 'development', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:54:8', '2025-02-24T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:9', '2025-02-24T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:10', '2025-02-24T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:54:11', '2025-02-24T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:55:0', '2025-02-25T00:00:00+00:00', 'development', 1, 85, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:55:1', '2025-02-25T02:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:2', '2025-02-25T04:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:3', '2025-02-25T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.64, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:55:4', '2025-02-25T08:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.43, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:5', '2025-02-25T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.18, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:6', '2025-02-25T12:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:7', '2025-02-25T14:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.15, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:8', '2025-02-25T16:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:9', '2025-02-25T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.46, 0.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:10', '2025-02-25T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:55:11', '2025-02-25T22:00:00+00:00', 'development', 0, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:0', '2025-02-26T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:56:1', '2025-02-26T02:00:00+00:00', 'development', 0, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:2', '2025-02-26T04:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.58, 1.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:3', '2025-02-26T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:56:4', '2025-02-26T08:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.55, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:5', '2025-02-26T10:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:6', '2025-02-26T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.5, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:7', '2025-02-26T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.49, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:8', '2025-02-26T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:56:9', '2025-02-26T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:56:10', '2025-02-26T20:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 1.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:56:11', '2025-02-26T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:0', '2025-02-27T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:1', '2025-02-27T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:57:2', '2025-02-27T04:00:00+00:00', 'development', 1, 95, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:3', '2025-02-27T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:4', '2025-02-27T08:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:5', '2025-02-27T10:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:6', '2025-02-27T12:00:00+00:00', 'development', 1, 55, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.54, 0.0, 1.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:7', '2025-02-27T14:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:8', '2025-02-27T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:9', '2025-02-27T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.04, 0.0, 0.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:10', '2025-02-27T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:57:11', '2025-02-27T22:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:0', '2025-02-28T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:1', '2025-02-28T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:58:2', '2025-02-28T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:3', '2025-02-28T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.54, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:58:4', '2025-02-28T08:00:00+00:00', 'development', 0, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 1.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:5', '2025-02-28T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:6', '2025-02-28T12:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:7', '2025-02-28T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:8', '2025-02-28T16:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.41, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:58:9', '2025-02-28T18:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.17, 0.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:58:10', '2025-02-28T20:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 0.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:58:11', '2025-02-28T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:0', '2025-03-01T00:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.3, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:1', '2025-03-01T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:2', '2025-03-01T04:00:00+00:00', 'development', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:59:3', '2025-03-01T06:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.63, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:4', '2025-03-01T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:5', '2025-03-01T10:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:59:6', '2025-03-01T12:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.39, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:59:7', '2025-03-01T14:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.68, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:8', '2025-03-01T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:9', '2025-03-01T18:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.25, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:10', '2025-03-01T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:59:11', '2025-03-01T22:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:0', '2025-03-02T00:00:00+00:00', 'development', 1, 95, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.25, 1.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:1', '2025-03-02T02:00:00+00:00', 'development', 0, 35, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:2', '2025-03-02T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:3', '2025-03-02T06:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.31, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:4', '2025-03-02T08:00:00+00:00', 'development', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.07, 0.0, 0.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:5', '2025-03-02T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:6', '2025-03-02T12:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:7', '2025-03-02T14:00:00+00:00', 'development', 1, 100, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.17, 1.0, 1.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:60:8', '2025-03-02T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:9', '2025-03-02T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:10', '2025-03-02T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:60:11', '2025-03-02T22:00:00+00:00', 'development', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 1.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:0', '2025-03-03T00:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:1', '2025-03-03T02:00:00+00:00', 'development', 1, 60, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.54, 1.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:2', '2025-03-03T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:3', '2025-03-03T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:4', '2025-03-03T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:5', '2025-03-03T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:6', '2025-03-03T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:7', '2025-03-03T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:8', '2025-03-03T16:00:00+00:00', 'development', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 1.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:9', '2025-03-03T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:10', '2025-03-03T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:61:11', '2025-03-03T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:0', '2025-03-04T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:1', '2025-03-04T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.48, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:2', '2025-03-04T04:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:3', '2025-03-04T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.42, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:4', '2025-03-04T08:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:5', '2025-03-04T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:6', '2025-03-04T12:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.28, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:7', '2025-03-04T14:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:62:8', '2025-03-04T16:00:00+00:00', 'development', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:9', '2025-03-04T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:62:10', '2025-03-04T20:00:00+00:00', 'development', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 1.0, 1.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:62:11', '2025-03-04T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:0', '2025-03-05T00:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:63:1', '2025-03-05T02:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:2', '2025-03-05T04:00:00+00:00', 'development', 0, 35, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:63:3', '2025-03-05T06:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.55, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:63:4', '2025-03-05T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:63:5', '2025-03-05T10:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:6', '2025-03-05T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.34, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:7', '2025-03-05T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.2, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:8', '2025-03-05T16:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:9', '2025-03-05T18:00:00+00:00', 'development', 1, 55, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:10', '2025-03-05T20:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.63, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:63:11', '2025-03-05T22:00:00+00:00', 'development', 0, 55, 0, ARRAY[0.0, 0.0, 0.0, 0.0, 1.0, 0.23, 0.0, 1.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:64:0', '2025-03-06T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:1', '2025-03-06T02:00:00+00:00', 'development', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 1.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:2', '2025-03-06T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:3', '2025-03-06T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:4', '2025-03-06T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:5', '2025-03-06T10:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 1.0, 0.0, 1.0, 1.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:6', '2025-03-06T12:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 1.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:7', '2025-03-06T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:8', '2025-03-06T16:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:64:9', '2025-03-06T18:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.7, 0.0, 0.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:10', '2025-03-06T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.09, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:64:11', '2025-03-06T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:0', '2025-03-07T00:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.73, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:1', '2025-03-07T02:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:2', '2025-03-07T04:00:00+00:00', 'development', 1, 30, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:3', '2025-03-07T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:4', '2025-03-07T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:5', '2025-03-07T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:6', '2025-03-07T12:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:7', '2025-03-07T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:8', '2025-03-07T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.72, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:9', '2025-03-07T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:65:10', '2025-03-07T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.63, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:65:11', '2025-03-07T22:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:0', '2025-03-08T00:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:1', '2025-03-08T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:66:2', '2025-03-08T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:3', '2025-03-08T06:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:4', '2025-03-08T08:00:00+00:00', 'development', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:5', '2025-03-08T10:00:00+00:00', 'development', 0, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.74, 0.0, 0.0, 1.0, 1.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:6', '2025-03-08T12:00:00+00:00', 'development', 0, 35, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 0.0, 0.55, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:7', '2025-03-08T14:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:8', '2025-03-08T16:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:66:9', '2025-03-08T18:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:66:10', '2025-03-08T20:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 0.0, 0.42, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:66:11', '2025-03-08T22:00:00+00:00', 'development', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 1.0, 1.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:0', '2025-03-09T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:1', '2025-03-09T02:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.66, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:2', '2025-03-09T04:00:00+00:00', 'development', 0, 20, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.36, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:67:3', '2025-03-09T06:00:00+00:00', 'development', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:4', '2025-03-09T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.49, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:5', '2025-03-09T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.32, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:6', '2025-03-09T12:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:7', '2025-03-09T14:00:00+00:00', 'development', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.08, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:8', '2025-03-09T16:00:00+00:00', 'development', 1, 55, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.09, 0.0, 1.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:9', '2025-03-09T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.32, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:10', '2025-03-09T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:67:11', '2025-03-09T22:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.14, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:68:0', '2025-03-10T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:1', '2025-03-10T02:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:2', '2025-03-10T04:00:00+00:00', 'development', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.51, 0.0, 1.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:3', '2025-03-10T06:00:00+00:00', 'development', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:4', '2025-03-10T08:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:5', '2025-03-10T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:6', '2025-03-10T12:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:7', '2025-03-10T14:00:00+00:00', 'development', 1, 65, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:68:8', '2025-03-10T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:9', '2025-03-10T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.61, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:68:10', '2025-03-10T20:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:68:11', '2025-03-10T22:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.48, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:0', '2025-03-11T00:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:1', '2025-03-11T02:00:00+00:00', 'development', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:69:2', '2025-03-11T04:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:3', '2025-03-11T06:00:00+00:00', 'development', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:4', '2025-03-11T08:00:00+00:00', 'development', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:69:5', '2025-03-11T10:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:6', '2025-03-11T12:00:00+00:00', 'development', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 1.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:69:7', '2025-03-11T14:00:00+00:00', 'development', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:69:8', '2025-03-11T16:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:9', '2025-03-11T18:00:00+00:00', 'development', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.71, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:10', '2025-03-11T20:00:00+00:00', 'development', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:69:11', '2025-03-11T22:00:00+00:00', 'development', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:0', '2025-03-12T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:1', '2025-03-12T02:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.34, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:70:2', '2025-03-12T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:3', '2025-03-12T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:4', '2025-03-12T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:5', '2025-03-12T10:00:00+00:00', 'validation', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 1.0, 0.0, 1.0, 1.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:6', '2025-03-12T12:00:00+00:00', 'validation', 0, 35, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.11, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:70:7', '2025-03-12T14:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:8', '2025-03-12T16:00:00+00:00', 'validation', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 1.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:70:9', '2025-03-12T18:00:00+00:00', 'validation', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.48, 0.0, 0.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:70:10', '2025-03-12T20:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.11, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:70:11', '2025-03-12T22:00:00+00:00', 'validation', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.62, 0.0, 1.0, 1.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:0', '2025-03-13T00:00:00+00:00', 'validation', 0, 80, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.68, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:1', '2025-03-13T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:2', '2025-03-13T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:3', '2025-03-13T06:00:00+00:00', 'validation', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.26, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:4', '2025-03-13T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:5', '2025-03-13T10:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:71:6', '2025-03-13T12:00:00+00:00', 'validation', 1, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:71:7', '2025-03-13T14:00:00+00:00', 'validation', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:8', '2025-03-13T16:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:9', '2025-03-13T18:00:00+00:00', 'validation', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:10', '2025-03-13T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 0.0, 0.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:71:11', '2025-03-13T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.01, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:0', '2025-03-14T00:00:00+00:00', 'validation', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:1', '2025-03-14T02:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:2', '2025-03-14T04:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:3', '2025-03-14T06:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:4', '2025-03-14T08:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:5', '2025-03-14T10:00:00+00:00', 'validation', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:6', '2025-03-14T12:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:7', '2025-03-14T14:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.58, 1.0, 1.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:8', '2025-03-14T16:00:00+00:00', 'validation', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.35, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:72:9', '2025-03-14T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:10', '2025-03-14T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.03, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:72:11', '2025-03-14T22:00:00+00:00', 'validation', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.26, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:0', '2025-03-15T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:1', '2025-03-15T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:2', '2025-03-15T04:00:00+00:00', 'validation', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:3', '2025-03-15T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:4', '2025-03-15T08:00:00+00:00', 'validation', 0, 35, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:73:5', '2025-03-15T10:00:00+00:00', 'validation', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 1.0, 0.0, 1.0, 1.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:6', '2025-03-15T12:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:7', '2025-03-15T14:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:8', '2025-03-15T16:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:73:9', '2025-03-15T18:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:73:10', '2025-03-15T20:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:73:11', '2025-03-15T22:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:74:0', '2025-03-16T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:1', '2025-03-16T02:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:74:2', '2025-03-16T04:00:00+00:00', 'validation', 1, 60, 0, ARRAY[1.0, 1.0, 0.0, 0.0, 1.0, 0.46, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:74:3', '2025-03-16T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:4', '2025-03-16T08:00:00+00:00', 'validation', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.3, 0.0, 1.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:5', '2025-03-16T10:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:6', '2025-03-16T12:00:00+00:00', 'validation', 0, 50, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 1.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:74:7', '2025-03-16T14:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:8', '2025-03-16T16:00:00+00:00', 'validation', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:9', '2025-03-16T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:10', '2025-03-16T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:74:11', '2025-03-16T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:0', '2025-03-17T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:1', '2025-03-17T02:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:2', '2025-03-17T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.18, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:3', '2025-03-17T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:4', '2025-03-17T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:5', '2025-03-17T10:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.44, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:6', '2025-03-17T12:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:75:7', '2025-03-17T14:00:00+00:00', 'validation', 1, 90, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:75:8', '2025-03-17T16:00:00+00:00', 'validation', 1, 55, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.36, 0.0, 1.0, 0.0, 1.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:9', '2025-03-17T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:10', '2025-03-17T20:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.5, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:75:11', '2025-03-17T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:0', '2025-03-18T00:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.73, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:1', '2025-03-18T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:2', '2025-03-18T04:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:76:3', '2025-03-18T06:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:4', '2025-03-18T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.26, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:5', '2025-03-18T10:00:00+00:00', 'validation', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.5, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:6', '2025-03-18T12:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.69, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:76:7', '2025-03-18T14:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:8', '2025-03-18T16:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.28, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:9', '2025-03-18T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.51, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:10', '2025-03-18T20:00:00+00:00', 'validation', 1, 55, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.66, 0.0, 1.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:76:11', '2025-03-18T22:00:00+00:00', 'validation', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 1.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:0', '2025-03-19T00:00:00+00:00', 'validation', 1, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:1', '2025-03-19T02:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.54, 1.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:77:2', '2025-03-19T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:3', '2025-03-19T06:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:77:4', '2025-03-19T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:5', '2025-03-19T10:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:6', '2025-03-19T12:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:7', '2025-03-19T14:00:00+00:00', 'validation', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.6, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:8', '2025-03-19T16:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:77:9', '2025-03-19T18:00:00+00:00', 'validation', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:10', '2025-03-19T20:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 0.0, 0.53, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:77:11', '2025-03-19T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.63, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:0', '2025-03-20T00:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.26, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:78:1', '2025-03-20T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.34, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:2', '2025-03-20T04:00:00+00:00', 'validation', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:3', '2025-03-20T06:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:78:4', '2025-03-20T08:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.16, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:78:5', '2025-03-20T10:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:6', '2025-03-20T12:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:7', '2025-03-20T14:00:00+00:00', 'validation', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:8', '2025-03-20T16:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:9', '2025-03-20T18:00:00+00:00', 'validation', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:10', '2025-03-20T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:78:11', '2025-03-20T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.21, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:0', '2025-03-21T00:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.25, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:79:1', '2025-03-21T02:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:2', '2025-03-21T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:3', '2025-03-21T06:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:79:4', '2025-03-21T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:5', '2025-03-21T10:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 0.0, 0.0, 1.0, 0.05, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:6', '2025-03-21T12:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.71, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:7', '2025-03-21T14:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:79:8', '2025-03-21T16:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:79:9', '2025-03-21T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:10', '2025-03-21T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.27, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:79:11', '2025-03-21T22:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.2, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:80:0', '2025-03-22T00:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:1', '2025-03-22T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:2', '2025-03-22T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:3', '2025-03-22T06:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.49, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:80:4', '2025-03-22T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.22, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:5', '2025-03-22T10:00:00+00:00', 'validation', 1, 50, 0, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.44, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:80:6', '2025-03-22T12:00:00+00:00', 'validation', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:80:7', '2025-03-22T14:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:8', '2025-03-22T16:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.08, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:9', '2025-03-22T18:00:00+00:00', 'validation', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 1.0, 1.0, 1.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:10', '2025-03-22T20:00:00+00:00', 'validation', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:80:11', '2025-03-22T22:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.42, 0.0, 1.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:0', '2025-03-23T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:1', '2025-03-23T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:2', '2025-03-23T04:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.08, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:3', '2025-03-23T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:4', '2025-03-23T08:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:81:5', '2025-03-23T10:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:6', '2025-03-23T12:00:00+00:00', 'validation', 1, 100, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.44, 1.0, 1.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:81:7', '2025-03-23T14:00:00+00:00', 'validation', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:8', '2025-03-23T16:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:9', '2025-03-23T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:10', '2025-03-23T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:81:11', '2025-03-23T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:0', '2025-03-24T00:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:1', '2025-03-24T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:2', '2025-03-24T04:00:00+00:00', 'validation', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.43, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:3', '2025-03-24T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.2, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:4', '2025-03-24T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:5', '2025-03-24T10:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:6', '2025-03-24T12:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:82:7', '2025-03-24T14:00:00+00:00', 'validation', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:8', '2025-03-24T16:00:00+00:00', 'validation', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:82:9', '2025-03-24T18:00:00+00:00', 'validation', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:10', '2025-03-24T20:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.68, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:82:11', '2025-03-24T22:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.48, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:0', '2025-03-25T00:00:00+00:00', 'validation', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.62, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:1', '2025-03-25T02:00:00+00:00', 'validation', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.5, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:2', '2025-03-25T04:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:83:3', '2025-03-25T06:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.49, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:4', '2025-03-25T08:00:00+00:00', 'validation', 1, 60, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:83:5', '2025-03-25T10:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:6', '2025-03-25T12:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:7', '2025-03-25T14:00:00+00:00', 'validation', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.35, 0.0, 1.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:8', '2025-03-25T16:00:00+00:00', 'validation', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:9', '2025-03-25T18:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:10', '2025-03-25T20:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:83:11', '2025-03-25T22:00:00+00:00', 'validation', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:84:0', '2025-03-26T00:00:00+00:00', 'validation', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:1', '2025-03-26T02:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:2', '2025-03-26T04:00:00+00:00', 'validation', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:3', '2025-03-26T06:00:00+00:00', 'validation', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.17, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:4', '2025-03-26T08:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.32, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:5', '2025-03-26T10:00:00+00:00', 'validation', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.25, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:84:6', '2025-03-26T12:00:00+00:00', 'validation', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:7', '2025-03-26T14:00:00+00:00', 'validation', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:84:8', '2025-03-26T16:00:00+00:00', 'validation', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.22, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:9', '2025-03-26T18:00:00+00:00', 'validation', 1, 100, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.25, 0.0, 1.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:10', '2025-03-26T20:00:00+00:00', 'validation', 0, 60, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.55, 1.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:84:11', '2025-03-26T22:00:00+00:00', 'validation', 0, 35, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 0.0, 0.68, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:0', '2025-03-27T00:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:1', '2025-03-27T02:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.04, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:2', '2025-03-27T04:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:85:3', '2025-03-27T06:00:00+00:00', 'test', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 1.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:4', '2025-03-27T08:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:5', '2025-03-27T10:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.58, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:85:6', '2025-03-27T12:00:00+00:00', 'test', 1, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.59, 0.0, 0.0, 1.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:7', '2025-03-27T14:00:00+00:00', 'test', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:8', '2025-03-27T16:00:00+00:00', 'test', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:9', '2025-03-27T18:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:85:10', '2025-03-27T20:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 1.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:85:11', '2025-03-27T22:00:00+00:00', 'test', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.26, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:0', '2025-03-28T00:00:00+00:00', 'test', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.68, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:1', '2025-03-28T02:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:86:2', '2025-03-28T04:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.4, 0.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:3', '2025-03-28T06:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:86:4', '2025-03-28T08:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.33, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:5', '2025-03-28T10:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:6', '2025-03-28T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.66, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:7', '2025-03-28T14:00:00+00:00', 'test', 1, 85, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.16, 0.0, 1.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:8', '2025-03-28T16:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.5, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:9', '2025-03-28T18:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.22, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:10', '2025-03-28T20:00:00+00:00', 'test', 1, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:86:11', '2025-03-28T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:0', '2025-03-29T00:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.12, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:1', '2025-03-29T02:00:00+00:00', 'test', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:87:2', '2025-03-29T04:00:00+00:00', 'test', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.29, 0.0, 0.0, 0.0, 1.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:3', '2025-03-29T06:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:4', '2025-03-29T08:00:00+00:00', 'test', 1, 20, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.4, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:87:5', '2025-03-29T10:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:6', '2025-03-29T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:7', '2025-03-29T14:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:8', '2025-03-29T16:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.51, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:9', '2025-03-29T18:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:10', '2025-03-29T20:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:87:11', '2025-03-29T22:00:00+00:00', 'test', 1, 60, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:0', '2025-03-30T00:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 0.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:1', '2025-03-30T02:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.04, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:88:2', '2025-03-30T04:00:00+00:00', 'test', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.32, 1.0, 1.0, 1.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:3', '2025-03-30T06:00:00+00:00', 'test', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:4', '2025-03-30T08:00:00+00:00', 'test', 1, 60, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:5', '2025-03-30T10:00:00+00:00', 'test', 0, 80, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.6, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:88:6', '2025-03-30T12:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:88:7', '2025-03-30T14:00:00+00:00', 'test', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 1.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:8', '2025-03-30T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.4, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:9', '2025-03-30T18:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:10', '2025-03-30T20:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:88:11', '2025-03-30T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:0', '2025-03-31T00:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.19, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:89:1', '2025-03-31T02:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:89:2', '2025-03-31T04:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.06, 0.0, 1.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:3', '2025-03-31T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:4', '2025-03-31T08:00:00+00:00', 'test', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.74, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:89:5', '2025-03-31T10:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.68, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:89:6', '2025-03-31T12:00:00+00:00', 'test', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:7', '2025-03-31T14:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:8', '2025-03-31T16:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.65, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:9', '2025-03-31T18:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.67, 0.0, 1.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:10', '2025-03-31T20:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:89:11', '2025-03-31T22:00:00+00:00', 'test', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 1.0, 1.0, 1.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:90:0', '2025-04-01T00:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.52, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:1', '2025-04-01T02:00:00+00:00', 'test', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:2', '2025-04-01T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:3', '2025-04-01T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.02, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:4', '2025-04-01T08:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:5', '2025-04-01T10:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.6, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:6', '2025-04-01T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:7', '2025-04-01T14:00:00+00:00', 'test', 1, 65, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.33, 0.0, 0.0, 1.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:8', '2025-04-01T16:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.63, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:90:9', '2025-04-01T18:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.03, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:90:10', '2025-04-01T20:00:00+00:00', 'test', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.48, 0.0, 1.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:90:11', '2025-04-01T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.17, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:0', '2025-04-02T00:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.49, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:91:1', '2025-04-02T02:00:00+00:00', 'test', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.67, 0.0, 0.0, 1.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:2', '2025-04-02T04:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.07, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:91:3', '2025-04-02T06:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.31, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:91:4', '2025-04-02T08:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.52, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:5', '2025-04-02T10:00:00+00:00', 'test', 0, 30, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:6', '2025-04-02T12:00:00+00:00', 'test', 1, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.31, 0.0, 0.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:7', '2025-04-02T14:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.7, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:91:8', '2025-04-02T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:9', '2025-04-02T18:00:00+00:00', 'test', 1, 0, 0, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.57, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:91:10', '2025-04-02T20:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.42, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:91:11', '2025-04-02T22:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:0', '2025-04-03T00:00:00+00:00', 'test', 0, 60, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:1', '2025-04-03T02:00:00+00:00', 'test', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:92:2', '2025-04-03T04:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.67, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:3', '2025-04-03T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.55, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:92:4', '2025-04-03T08:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 0.0, 0.0, 0.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:5', '2025-04-03T10:00:00+00:00', 'test', 0, 35, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:6', '2025-04-03T12:00:00+00:00', 'test', 1, 100, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.13, 0.0, 1.0, 0.0, 1.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:7', '2025-04-03T14:00:00+00:00', 'test', 0, 60, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.44, 1.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:92:8', '2025-04-03T16:00:00+00:00', 'test', 1, 80, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.16, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:92:9', '2025-04-03T18:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.1, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:92:10', '2025-04-03T20:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.08, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:92:11', '2025-04-03T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:0', '2025-04-04T00:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.48, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:1', '2025-04-04T02:00:00+00:00', 'test', 0, 95, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.19, 1.0, 0.0, 0.0, 1.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:2', '2025-04-04T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:3', '2025-04-04T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 0.0, 0.0, 0.0, 0.41, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:4', '2025-04-04T08:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.35, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:93:5', '2025-04-04T10:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 0.0, 1.0, 0.0, 1.0, 0.47, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:6', '2025-04-04T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:7', '2025-04-04T14:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.45, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:93:8', '2025-04-04T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.48, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:9', '2025-04-04T18:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.11, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:10', '2025-04-04T20:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.47, 0.0, 0.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:93:11', '2025-04-04T22:00:00+00:00', 'test', 1, 35, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 1.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:0', '2025-04-05T00:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:1', '2025-04-05T02:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 0.0, 0.0, 1.0, 0.0, 0.14, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:94:2', '2025-04-05T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.38, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:3', '2025-04-05T06:00:00+00:00', 'test', 1, 95, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 1.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:4', '2025-04-05T08:00:00+00:00', 'test', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:5', '2025-04-05T10:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:94:6', '2025-04-05T12:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.36, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:94:7', '2025-04-05T14:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 0.0]),
  ('synthetic-auth-v2', 'synthetic:94:8', '2025-04-05T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.11, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:9', '2025-04-05T18:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:94:10', '2025-04-05T20:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 0.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:94:11', '2025-04-05T22:00:00+00:00', 'test', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.11, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:95:0', '2025-04-06T00:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:1', '2025-04-06T02:00:00+00:00', 'test', 1, 60, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.61, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:2', '2025-04-06T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.24, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:3', '2025-04-06T06:00:00+00:00', 'test', 1, 80, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.34, 1.0, 1.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:95:4', '2025-04-06T08:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:5', '2025-04-06T10:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.66, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:6', '2025-04-06T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.02, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:7', '2025-04-06T14:00:00+00:00', 'test', 1, 60, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.64, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:8', '2025-04-06T16:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.51, 0.0, 1.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:9', '2025-04-06T18:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:95:10', '2025-04-06T20:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:95:11', '2025-04-06T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.63, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:0', '2025-04-07T00:00:00+00:00', 'test', 0, 30, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.26, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:96:1', '2025-04-07T02:00:00+00:00', 'test', 1, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.23, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:96:2', '2025-04-07T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:3', '2025-04-07T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:4', '2025-04-07T08:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:5', '2025-04-07T10:00:00+00:00', 'test', 1, 95, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.53, 0.0, 0.0, 0.0, 1.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:6', '2025-04-07T12:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.61, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:7', '2025-04-07T14:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.13, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:8', '2025-04-07T16:00:00+00:00', 'test', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:9', '2025-04-07T18:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.37, 0.0, 0.0, 0.0, 1.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:96:10', '2025-04-07T20:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.59, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:96:11', '2025-04-07T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.3, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:0', '2025-04-08T00:00:00+00:00', 'test', 1, 90, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:1', '2025-04-08T02:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:2', '2025-04-08T04:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.54, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:97:3', '2025-04-08T06:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.46, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:97:4', '2025-04-08T08:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.62, 0.0, 1.0, 1.0, 0.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:5', '2025-04-08T10:00:00+00:00', 'test', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.12, 0.0, 1.0, 1.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:6', '2025-04-08T12:00:00+00:00', 'test', 0, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.19, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:7', '2025-04-08T14:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.31, 0.0, 0.0, 0.0, 1.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:8', '2025-04-08T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:97:9', '2025-04-08T18:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.34, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 0.0]),
  ('synthetic-auth-v2', 'synthetic:97:10', '2025-04-08T20:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:97:11', '2025-04-08T22:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.09, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:0', '2025-04-09T00:00:00+00:00', 'test', 1, 60, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0]),
  ('synthetic-auth-v2', 'synthetic:98:1', '2025-04-09T02:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.7, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:2', '2025-04-09T04:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.27, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:3', '2025-04-09T06:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.39, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 0.0]),
  ('synthetic-auth-v2', 'synthetic:98:4', '2025-04-09T08:00:00+00:00', 'test', 0, 35, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0, 1.0, 0.8660254037844387, -0.4999999999999998, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:5', '2025-04-09T10:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.73, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:6', '2025-04-09T12:00:00+00:00', 'test', 1, 80, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.71, 0.0, 1.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:7', '2025-04-09T14:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.73, 0.0, 0.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:8', '2025-04-09T16:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 0.0, 1.0, 0.0, 1.0, 0.52, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:9', '2025-04-09T18:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.15, 0.0, 0.0, 0.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:10', '2025-04-09T20:00:00+00:00', 'test', 1, 100, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.59, 1.0, 0.0, 0.0, 1.0, -0.8660254037844386, 0.5000000000000001, 1.0]),
  ('synthetic-auth-v2', 'synthetic:98:11', '2025-04-09T22:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.69, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:0', '2025-04-10T00:00:00+00:00', 'test', 0, 55, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 0.0, 0.49, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:1', '2025-04-10T02:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 0.0, 1.0, 0.21, 0.0, 0.0, 0.0, 0.0, 0.49999999999999994, 0.8660254037844387, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:2', '2025-04-10T04:00:00+00:00', 'test', 0, 0, 0, ARRAY[1.0, 1.0, 1.0, 0.0, 1.0, 0.14, 0.0, 0.0, 0.0, 0.0, 0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:3', '2025-04-10T06:00:00+00:00', 'test', 0, 0, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.68, 0.0, 0.0, 0.0, 0.0, 1.0, 6.123233995736766e-17, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:4', '2025-04-10T08:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 0.0, 1.0, 1.0, 0.0, 0.39, 0.0, 1.0, 0.0, 0.0, 0.8660254037844387, -0.4999999999999998, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:5', '2025-04-10T10:00:00+00:00', 'test', 0, 20, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.33, 0.0, 1.0, 0.0, 0.0, 0.49999999999999994, -0.8660254037844387, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:6', '2025-04-10T12:00:00+00:00', 'test', 1, 0, 1, ARRAY[1.0, 1.0, 1.0, 0.0, 0.0, 0.51, 0.0, 0.0, 0.0, 0.0, 1.2246467991473532e-16, -1.0, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:7', '2025-04-10T14:00:00+00:00', 'test', 0, 20, 1, ARRAY[0.0, 1.0, 0.0, 0.0, 1.0, 0.72, 0.0, 1.0, 0.0, 0.0, -0.4999999999999997, -0.8660254037844388, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:8', '2025-04-10T16:00:00+00:00', 'test', 1, 0, 0, ARRAY[1.0, 1.0, 1.0, 1.0, 0.0, 0.38, 0.0, 0.0, 0.0, 0.0, -0.8660254037844384, -0.5000000000000004, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:9', '2025-04-10T18:00:00+00:00', 'test', 1, 50, 1, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.56, 0.0, 1.0, 1.0, 0.0, -1.0, -1.8369701987210297e-16, 1.0]),
  ('synthetic-auth-v2', 'synthetic:99:10', '2025-04-10T20:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 0.0, 1.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, -0.8660254037844386, 0.5000000000000001, 0.0]),
  ('synthetic-auth-v2', 'synthetic:99:11', '2025-04-10T22:00:00+00:00', 'test', 0, 0, 0, ARRAY[0.0, 1.0, 1.0, 1.0, 0.0, 0.57, 0.0, 0.0, 0.0, 0.0, -0.5000000000000004, 0.8660254037844384, 0.0]);

CREATE TABLE soclite.hosted_report_files (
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
WHERE u.username = 'admin' AND r.code = 'admin';

INSERT INTO assets (hostname, ip_address, asset_type, criticality, business_owner, location, os_family, tags, is_internet_facing) VALUES
 ('SRV-DC01','10.0.0.5','server','critical','TI','Datacenter principal','Windows Server 2022','{dominio,ad}','f'),
 ('SRV-DB01','10.0.0.9','server','critical','TI','Datacenter principal','Ubuntu 22.04','{postgres,datos}','f'),
 ('SRV-WEB01','10.0.1.10','server','high','Marketing','DMZ','Ubuntu 22.04','{nginx,publico}','t'),
 ('FW-EDGE01','10.0.0.1','firewall','critical','TI','Borde perimetral','OPNsense 24.1','{perimetro,vpn}','t'),
 ('WKS-CONTAB01','10.0.4.21','workstation','high','Finanzas','Oficina central','Windows 11','{finanzas}','f'),
 ('WKS-RRHH03','10.0.4.55','workstation','medium','RRHH','Oficina central','Windows 11','{rrhh}','f'),
 ('SRV-MAIL01','10.0.2.20','server','high','TI','DMZ','Debian 12','{correo,smtp}','t'),
 ('PLC-PLANTA1','10.0.9.31','ot','critical','Operaciones','Planta industrial','Windows 10 IoT','{ot,scada}','f')
ON CONFLICT (hostname) DO NOTHING;

-- ---------------------------------------------------------------------
-- 5. OBJETIVOS KPI (baseline de gestión)
-- ---------------------------------------------------------------------
INSERT INTO kpi_targets (kpi_code, description, target_value, unit, direction) VALUES
 ('mttt_critical','MTTT para alertas críticas','900','seconds','lower_is_better'),
 ('mttt_high','MTTT para alertas altas','3600','seconds','lower_is_better'),
 ('fp_rate','Tasa de falsos positivos tolerada','0.30','percent','lower_is_better'),
 ('sla_compliance_critical','Cumplimiento SLA crítico','0.95','percent','higher_is_better'),
 ('automation_rate','Porcentaje de alertas triadas automáticamente','0.85','percent','higher_is_better'),
 ('noise_reduction','Reducción de ruido respecto al SIEM','0.70','percent','higher_is_better')
ON CONFLICT (kpi_code) DO NOTHING;

-- ---------------------------------------------------------------------
-- 6. INTEGRACIONES
-- ---------------------------------------------------------------------
INSERT INTO integrations (code, name, category, base_url, config, secret_ref) VALUES
 ('wazuh','Wazuh Manager','siem','https://wazuh.org.local:55000','{"verify_tls": true, "poll_interval_sec": 0}','WAZUH_API_TOKEN'),
 ('opnsense','OPNsense IDS','siem','https://fw.org.local','{"verify_tls": false}','OPNSENSE_API_KEY'),
 ('virustotal','VirusTotal','ti','https://www.virustotal.com/api/v3','{"rate_limit_per_min": 4}','VIRUSTOTAL_API_KEY'),
 ('abuseipdb','AbuseIPDB','ti','https://api.abuseipdb.com/api/v2','{"max_age_days": 90}','ABUSEIPDB_API_KEY'),
 ('geoip','MaxMind GeoLite2 / ip-api','ti','http://geoip:8080','{"local_db": true}','GEOIP_LICENSE_KEY'),
 ('slack','Slack SOC','notification','https://hooks.slack.com','{"channel": "#soc-alertas"}','SLACK_WEBHOOK_URL'),
 ('telegram','Telegram SOC','notification','https://api.telegram.org','{"chat_id": "-100123456"}','TELEGRAM_BOT_TOKEN'),
 ('osticket','osTicket','ticketing','https://soporte.org.local/api','{"default_dept": "Seguridad"}','OSTICKET_API_KEY'),
 ('ollama','Ollama (LLM local)','llm','http://ollama:11434','{"model": "llama3.1:8b", "timeout_sec": 120}','OLLAMA_HOST'),
 ('langchain','Microservicio de triaje','llm','http://langchain:8001','{"prompt_version": "triage_v3"}','INTERNAL_SERVICE_TOKEN')
ON CONFLICT (code) DO NOTHING;

-- ---------------------------------------------------------------------
-- 7. ALERTAS DE DEMOSTRACIÓN
-- ---------------------------------------------------------------------
INSERT INTO alerts (alert_fingerprint, source_type, source_name, rule_id, rule_level, rule_description,
                    rule_groups, severity, severity_raw, status, source_ip, dest_ip, agent_name, asset_id,
                    mitre_technique, full_log, raw_payload, risk_score, verdict, assigned_to, occurred_at, triaged_at)
VALUES
 ('wazuh:5710:10.0.4.21:2025-01-31T14:20Z','wazuh','wazuh-manager','5710',10,
  'Attempt to login using a non-existent user','{authentication_failed,sshd}', 'high',10,'triaged',
  '203.0.113.44','10.0.4.21','WKS-CONTAB01',(SELECT id FROM assets WHERE hostname='WKS-CONTAB01'),
  'T1110.001','sshd: Failed password for invalid user admin from 203.0.113.44',
  '{"decoder":"sshd","location":"/var/log/auth.log"}',82,'true_positive',(SELECT id FROM users WHERE username='analista1'),
  now() - INTERVAL '2 hours', now() - INTERVAL '2 hours' + INTERVAL '3 minutes'),

 ('wazuh:60106:10.0.1.10:2025-01-31T13:05Z','wazuh','wazuh-manager','60106',7,
  'Multiple web server 400 error codes from same source IP','{web,appsec}', 'medium',7,'triaged',
  '198.51.100.77','10.0.1.10','SRV-WEB01',(SELECT id FROM assets WHERE hostname='SRV-WEB01'),
  'T1595.002','nginx: 42 requests with status 400 in 60s','{"decoder":"web-accesslog"}',34,'benign',
  (SELECT id FROM users WHERE username='analista2'), now() - INTERVAL '5 hours', now() - INTERVAL '5 hours' + INTERVAL '8 minutes'),

 ('opnsense:ids_alert:10.0.9.31:2025-01-31T11:40Z','opnsense','opnsense-ids','IDS-9001',12,
  'ET MALWARE Possible Cobalt Strike Beacon','{ids,et_malware}', 'critical',12,'escalated',
  '10.0.9.31','192.0.2.55','PLC-PLANTA1',(SELECT id FROM assets WHERE hostname='PLC-PLANTA1'),
  'T1071.001','Suricata: ET MALWARE Cobalt Strike Malleable C2','{"sid":"2019141"}',95,'true_positive',
  (SELECT id FROM users WHERE username='soc_manager'), now() - INTERVAL '1 day', now() - INTERVAL '1 day' + INTERVAL '2 minutes'),

 ('wazuh:5501:10.0.0.9:2025-01-30T09:12Z','wazuh','wazuh-manager','5501',5,
  'PAM: Login session opened','{pam,syslog}', 'info',5,'false_positive',
  '10.0.4.21','10.0.0.9','SRV-DB01',(SELECT id FROM assets WHERE hostname='SRV-DB01'),
  NULL,'pam_unix(cron:session): session opened for user postgres','{"decoder":"pam"}',5,'false_positive',
  (SELECT id FROM users WHERE username='analista1'), now() - INTERVAL '2 days', now() - INTERVAL '2 days' + INTERVAL '1 minute'),

 ('wazuh:87105:10.0.0.5:2025-01-31T16:02Z','wazuh','wazuh-manager','87105',12,
  'Possible ransomware behavior detected: mass file encryption','{ransomware,sysmon}', 'critical',12,'pending',
  '10.0.4.55','10.0.0.5','SRV-DC01',(SELECT id FROM assets WHERE hostname='SRV-DC01'),
  'T1486','sysmon: 1200 file writes with extension .locked in 30s','{"decoder":"sysmon"}',NULL,NULL,
  NULL, now() - INTERVAL '12 minutes', NULL)
ON CONFLICT (alert_fingerprint) DO NOTHING;

-- Triajes (resultados LLM) para las alertas demo
INSERT INTO triage_results (alert_id, verdict, severity, risk_score, confidence, summary, reasoning,
       recommended_actions, mitre_techniques, iocs, model_name, model_provider, prompt_version,
       tokens_in, tokens_out, latency_ms, tools_used, human_feedback, feedback_by, feedback_at, is_current)
SELECT a.id, v.verdict::triage_verdict, v.severity::severity_level, v.risk_score, v.confidence,
       v.summary, v.reasoning::jsonb, v.actions::jsonb, v.mitre::text[], v.iocs::jsonb,
       'llama3.1:8b','ollama','triage_v3', 2140, 372, 6180,
       ARRAY['abuseipdb_lookup','geoip_lookup','wazuh_context'], v.feedback,
       (SELECT id FROM users WHERE username='analista1'), now() - INTERVAL '1 hour', TRUE
FROM alerts a
JOIN (VALUES
 ('wazuh:5710:10.0.4.21:2025-01-31T14:20Z','true_positive','high',82,0.91,
  'Ataque de fuerza bruta SSH contra WKS-CONTAB01 desde IP con 94% de reputación maliciosa en AbuseIPDB (312 reportes). 187 intentos en 4 minutos con usuarios inexistentes; no se observa autenticación exitosa.',
  '["La IP origen 203.0.113.44 aparece con 312 reportes de abuso en AbuseIPDB (score 94/100)","El patrón de 187 fallos de autenticación en 240 s corresponde a fuerza bruta automatizada (T1110.001)","El activo destino tiene criticidad alta (estación de Finanzas)","No hay eventos de autenticación exitosa posteriores al ataque","Regla Wazuh 5710 con nivel 10 es consistente con el comportamiento observado"]',
  '[{"order":1,"action":"Bloquear IP 203.0.113.44 en FW-EDGE01 durante 24 h","priority":"p1"},{"order":2,"action":"Forzar cambio de contraseña de cuentas locales del activo","priority":"p2"},{"order":3,"action":"Verificar integridad y ausencia de persistencia en WKS-CONTAB01","priority":"p2"}]',
  '{T1110.001,T1078}','[{"type":"ip","value":"203.0.113.44","verdict":"malicious","source":"abuseipdb","score":94}]','confirmed_tp'),

 ('wazuh:60106:10.0.1.10:2025-01-31T13:05Z','benign','medium',34,0.78,
  'Errores 400 generados por escáner de vulnerabilidades corporativo autorizado (Tenable) según rango de fechas de la ventana de escaneo; el User-Agent coincide con la herramienta aprobada.',
  '["El User-Agent corresponde a Nessus/Tenable, herramienta autorizada en el CMDB","La ventana horaria coincide con el escaneo planificado de la semana","No hay payloads de explotación ni respuestas 200 anómalas","La IP origen pertenece al rango interno de gestión de vulnerabilidades"]',
  '[{"order":1,"action":"Marcar regla 60106 como ruido durante ventanas de escaneo","priority":"p4"},{"order":2,"action":"Añadir exclusión temporal en la política de correlación","priority":"p4"}]',
  '{T1595.002}','[{"type":"ip","value":"198.51.100.77","verdict":"clean","source":"geoip","score":0}]','confirmed_fp'),

 ('opnsense:ids_alert:10.0.9.31:2025-01-31T11:40Z','true_positive','critical',95,0.94,
  'Posible baliza Cobalt Strike desde un PLC en red OT hacia 192.0.2.55, con periodicidad de 60 s y JA3 anómalo. Riesgo de compromiso de red industrial y movimiento lateral hacia SCADA.',
  '["Firma Suricata 2019141 (ET MALWARE Cobalt Strike Malleable C2) con confianza alta","La comunicación tiene periodicidad fija de 60 s (±2 s), patrón típico de beaconing","El origen es un activo OT/SCADA con criticidad crítica y sin tráfico a Internet esperado","El destino 192.0.2.55 no figura en ningún inventario ni allowlist de la organización","Ausencia de ventana de mantenimiento autorizada en ese horario"]',
  '[{"order":1,"action":"Aislar PLC-PLANTA1 a nivel de red (microsegmentación) de inmediato","priority":"p1"},{"order":2,"action":"Bloquear 192.0.2.55 en el perímetro y en el IDS","priority":"p1"},{"order":3,"action":"Activar protocolo de respuesta a incidentes OT y notificar a Operaciones","priority":"p1"},{"order":4,"action":"Capturar memoria y tráfico para análisis forense","priority":"p2"}]',
  '{T1071.001,T1021,T1105}','[{"type":"ip","value":"192.0.2.55","verdict":"malicious","source":"virustotal","score":88}]','confirmed_tp'),

 ('wazuh:5501:10.0.0.9:2025-01-30T09:12Z','false_positive','info',5,0.96,
  'Apertura de sesión PAM por tarea programada (cron) del usuario postgres; comportamiento esperado y documentado en la línea base.',
  '["El proceso padre es cron, no una sesión interactiva","El usuario postgres ejecuta tareas de mantenimiento diarias a esa hora","El origen es una IP interna del segmento de base de datos","Regla 5501 tiene nivel informativo y no indica anomalía"]',
  '[{"order":1,"action":"Añadir supresión para la regla 5501 cuando el proceso padre sea cron","priority":"p4"}]',
  '{}','[]','confirmed_fp')
) AS v(fp, verdict, severity, risk_score, confidence, summary, reasoning, actions, mitre, iocs, feedback)
  ON a.alert_fingerprint = v.fp
WHERE NOT EXISTS (SELECT 1 FROM triage_results t WHERE t.alert_id = a.id);

-- Enriquecimiento de ejemplo
INSERT INTO enrichment_data (alert_id, provider, indicator, indicator_type, verdict, score, malicious_count, total_engines, country, asn, as_owner, raw_response, cache_hit)
SELECT a.id, 'abuseipdb', '203.0.113.44','ip','malicious',94,312,NULL,'CN','AS4134','CHINANET-BACKBONE','{"abuseConfidenceScore":94,"totalReports":312}', FALSE
FROM alerts a WHERE a.alert_fingerprint='wazuh:5710:10.0.4.21:2025-01-31T14:20Z'
ON CONFLICT DO NOTHING;

INSERT INTO enrichment_data (alert_id, provider, indicator, indicator_type, verdict, score, malicious_count, total_engines, country, asn, as_owner, raw_response, cache_hit)
SELECT a.id, 'virustotal', '192.0.2.55','ip','malicious',88,52,72,'NL','AS9009','M247 Europe','{"last_analysis_stats":{"malicious":52,"suspicious":4,"harmless":16}}', FALSE
FROM alerts a WHERE a.alert_fingerprint='opnsense:ids_alert:10.0.9.31:2025-01-31T11:40Z'
ON CONFLICT DO NOTHING;

INSERT INTO enrichment_data (alert_id, provider, indicator, indicator_type, verdict, score, country, asn, as_owner, raw_response, cache_hit)
SELECT a.id, 'geoip', '198.51.100.77','ip','clean',0,'CL','AS27651','ENTEL CHILE','{"city":"Santiago","country":"CL"}', TRUE
FROM alerts a WHERE a.alert_fingerprint='wazuh:60106:10.0.1.10:2025-01-31T13:05Z'
ON CONFLICT DO NOTHING;

-- Incidente de demostración (caso OT)
INSERT INTO incidents (incident_code, title, description, status, priority, severity, category,
                       mitre_tactics, detected_at, owner_id, impact, created_by)
VALUES ('INC-2025-00088','Posible compromiso de PLC en red OT (baliza Cobalt Strike)',
        'Detección de beaconing hacia infraestructura C2 desde activo OT PLC-PLANTA1. Aislado preventivamente.',
        'contained','p1','critical','intrusion','{Command and Control,Lateral Movement}',
        now() - INTERVAL '1 day', (SELECT id FROM users WHERE username='soc_manager'),
        'Potencial interrupción de línea de producción y riesgo de movimiento lateral hacia SCADA.',
        (SELECT id FROM users WHERE username='analista1'))
ON CONFLICT (incident_code) DO NOTHING;

INSERT INTO incident_alerts (incident_id, alert_id, linked_by)
SELECT i.id, a.id, (SELECT id FROM users WHERE username='soc_manager')
FROM incidents i, alerts a
WHERE i.incident_code='INC-2025-00088'
  AND a.alert_fingerprint='opnsense:ids_alert:10.0.9.31:2025-01-31T11:40Z'
ON CONFLICT DO NOTHING;

INSERT INTO incident_actions (incident_id, action_type, description, status, automated, performed_by, started_at, finished_at)
SELECT i.id, 'isolate_host', 'Aislamiento de red de PLC-PLANTA1 (microsegmentación)', 'done', TRUE,
       (SELECT id FROM users WHERE username='soc_manager'), now() - INTERVAL '23 hours', now() - INTERVAL '23 hours' + INTERVAL '2 minutes'
FROM incidents i WHERE i.incident_code='INC-2025-00088'
ON CONFLICT DO NOTHING;

INSERT INTO incident_actions (incident_id, action_type, description, status, automated, performed_by, started_at, finished_at)
SELECT i.id, 'block_ip', 'Bloqueo de 192.0.2.55 en perímetro e IDS', 'done', FALSE,
       (SELECT id FROM users WHERE username='soc_manager'), now() - INTERVAL '22 hours', now() - INTERVAL '22 hours' + INTERVAL '6 minutes'
FROM incidents i WHERE i.incident_code='INC-2025-00088'
ON CONFLICT DO NOTHING;


COMMIT;

SELECT 'soclite_app' AS postgres_role, postgres_password, 'admin' AS admin_usuario, admin_password
FROM pg_temp.soclite_initial_credentials;
