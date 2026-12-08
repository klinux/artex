-- Who registered a task client certificate (0023): the operator through the
-- API ('user') or an agent through the register_client_cert tool ('agent').
-- An agent's registration never replaces the operator's entry for a host.
ALTER TABLE task_client_certs ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'user';
ALTER TABLE task_client_certs DROP CONSTRAINT IF EXISTS task_client_certs_source_check;
ALTER TABLE task_client_certs ADD CONSTRAINT task_client_certs_source_check CHECK (source IN ('user','agent'));
