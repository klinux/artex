-- Release lifecycle of per-task executor identities (P1c,
-- docs/design/task-egress-isolation.md section 5.1, "P1c status" in 5.11).
--
-- state (adds draining and quarantined to 0020):
--   active       held by the scope
--   draining     the scope is being torn down: its work is stopped and joined,
--                its processes reaped, its IPC objects and files cleaned. Set
--                before any teardown starts; no allocation or admission path
--                hands the scope a uid while it holds a draining row.
--   quarantined  a release step failed (state_reason says which). The uid stays
--                bound to its scope and is never handed out; the scope cannot
--                be admitted until a retry (start-up, or the operator) drives
--                the release to its end.
--   released     every release step succeeded in released_epoch
--   free         released in an earlier epoch and swept clean at start-up
--
-- A scope holds at most one active, draining or quarantined row. Every
-- statement is idempotent: the migration can be re-run by hand.
ALTER TABLE exec_identities ADD COLUMN IF NOT EXISTS state_reason   TEXT;
ALTER TABLE exec_identities ADD COLUMN IF NOT EXISTS draining_at    TIMESTAMPTZ;
ALTER TABLE exec_identities ADD COLUMN IF NOT EXISTS quarantined_at TIMESTAMPTZ;
ALTER TABLE exec_identities ADD COLUMN IF NOT EXISTS release_attempts INTEGER NOT NULL DEFAULT 0;

-- 0020 declared the state check inline; PostgreSQL named it
-- exec_identities_state_check.
ALTER TABLE exec_identities DROP CONSTRAINT IF EXISTS exec_identities_state_check;
ALTER TABLE exec_identities ADD CONSTRAINT exec_identities_state_check
    CHECK (state IN ('active','draining','quarantined','released','free'));

ALTER TABLE exec_identities DROP CONSTRAINT IF EXISTS exec_identities_active_scope;
ALTER TABLE exec_identities ADD CONSTRAINT exec_identities_active_scope CHECK (
    state NOT IN ('active','draining','quarantined')
    OR ((task_id IS NOT NULL) <> (conversation_id IS NOT NULL)));

ALTER TABLE exec_identities DROP CONSTRAINT IF EXISTS exec_identities_released_epoch;
ALTER TABLE exec_identities ADD CONSTRAINT exec_identities_released_epoch CHECK (
    state NOT IN ('released','free') OR released_epoch IS NOT NULL);

ALTER TABLE exec_identities DROP CONSTRAINT IF EXISTS exec_identities_draining_at;
ALTER TABLE exec_identities ADD CONSTRAINT exec_identities_draining_at CHECK (
    state <> 'draining' OR draining_at IS NOT NULL);

ALTER TABLE exec_identities DROP CONSTRAINT IF EXISTS exec_identities_quarantine_reason;
ALTER TABLE exec_identities ADD CONSTRAINT exec_identities_quarantine_reason CHECK (
    state <> 'quarantined' OR (state_reason IS NOT NULL AND state_reason <> '' AND quarantined_at IS NOT NULL));

-- One held (active, draining or quarantined) row per scope.
DROP INDEX IF EXISTS exec_identities_task_active;
DROP INDEX IF EXISTS exec_identities_conversation_active;
CREATE UNIQUE INDEX IF NOT EXISTS exec_identities_task_held
    ON exec_identities(task_id)
    WHERE state IN ('active','draining','quarantined') AND task_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS exec_identities_conversation_held
    ON exec_identities(conversation_id)
    WHERE state IN ('active','draining','quarantined') AND conversation_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS exec_identities_unsettled
    ON exec_identities(state) WHERE state IN ('draining','quarantined');
