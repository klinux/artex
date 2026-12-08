-- Client certificates for mutual TLS with a target (traffic/clientcert.go).
--
-- A task's entry names one exact target host (a name or an IP literal,
-- normalised: lower case, no port, no trailing dot): no wildcard, no suffix.
-- When a target the task reaches through the capture proxy asks for a client
-- certificate, the proxy presents the entry for that host on its own upstream
-- connection; the agents never get the private key.
--
-- key_pem is encrypted at rest (db/secrets.go, AAD "task_client_certs.key_pem").
-- cert_pem, the fingerprint and the parsed fields are public data and stay in
-- clear so the API can list them without decrypting anything.
CREATE TABLE IF NOT EXISTS task_client_certs (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT      NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host        TEXT        NOT NULL CHECK (host <> '' AND host = lower(host) AND position('*' IN host) = 0 AND position('/' IN host) = 0 AND right(host, 1) <> '.'),
    cert_pem    TEXT        NOT NULL,
    key_pem     TEXT        NOT NULL,
    fingerprint TEXT        NOT NULL,
    subject     TEXT        NOT NULL DEFAULT '',
    issuer      TEXT        NOT NULL DEFAULT '',
    not_after   TIMESTAMPTZ NOT NULL,
    note        TEXT        NOT NULL DEFAULT '',
    added_by    TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, host)
);
