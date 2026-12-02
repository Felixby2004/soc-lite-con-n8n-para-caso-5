BEGIN;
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

INSERT INTO soclite.permissions (code, module, action, description)
VALUES ('access:train', 'access', 'train', 'Entrenar modelos y ejecutar estudios de Optuna')
ON CONFLICT (code) DO NOTHING;

INSERT INTO soclite.role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM soclite.roles r JOIN soclite.permissions p ON p.code IN ('access:train')
WHERE r.code IN ('admin', 'soc_manager')
ON CONFLICT DO NOTHING;

COMMIT;
