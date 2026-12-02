BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('soclite:04-access-evaluation', 0));

CREATE TABLE IF NOT EXISTS soclite.access_reviews (
    access_log_id BIGINT PRIMARY KEY REFERENCES soclite.access_logs(id) ON DELETE CASCADE,
    label VARCHAR(12) NOT NULL CHECK (label IN ('expected', 'anomalous')),
    note VARCHAR(300),
    reviewed_by BIGINT REFERENCES soclite.users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NOT NULL
);

INSERT INTO soclite.permissions (code, module, action, description)
VALUES ('access:review', 'access', 'review', 'Validar eventos de acceso para medir la detección')
ON CONFLICT (code) DO NOTHING;

INSERT INTO soclite.role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM soclite.roles r JOIN soclite.permissions p ON p.code IN ('access:review')
WHERE r.code IN ('admin', 'soc_manager', 'analyst')
ON CONFLICT DO NOTHING;

COMMIT;
