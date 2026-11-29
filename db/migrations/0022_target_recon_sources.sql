-- Recon sources (D6, docs/design/task-egress-isolation.md section 6, "P2b
-- status" in 5.11): passive-recon APIs that task traffic may reach through
-- the ARTEX proxies without a per-task approval. Proxy only: never added to
-- the direct firewall sets. The list starts empty. An entry is one exact host
-- (a name or a public IP literal, normalised) and one port: no wildcard, no
-- suffix, no range, no port 0.
--
-- Every change is a row of target_recon_source_log with the approver (the
-- JWT subject of the operator), the time and the entry before and after.
CREATE TABLE IF NOT EXISTS target_recon_sources (
    id         BIGSERIAL PRIMARY KEY,
    host       TEXT        NOT NULL CHECK (host <> '' AND host = lower(host) AND position('*' IN host) = 0 AND position('/' IN host) = 0),
    port       INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    note       TEXT        NOT NULL DEFAULT '',
    added_by   TEXT        NOT NULL,
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (host, port)
);

CREATE TABLE IF NOT EXISTS target_recon_source_log (
    id         BIGSERIAL PRIMARY KEY,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    changed_by TEXT        NOT NULL,
    action     TEXT        NOT NULL CHECK (action IN ('add','remove')),
    host       TEXT        NOT NULL,
    port       INTEGER     NOT NULL,
    before     JSONB,
    after      JSONB
);
