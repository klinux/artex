-- Per-task executor identities (docs/design/task-egress-isolation.md, 5.1).
--
-- One row per uid ever handed out. gid = uid. A task or a conversation (the
-- scope; exactly one is set while the row is active) holds at most one active
-- uid. The scope columns carry no foreign key on purpose: deleting a task must
-- not delete the row, or its uid would look unused and could be handed out
-- again while files and processes of the old task may still carry it.
--
-- state:
--   active    held by the scope; persists across restarts (files carry the uid)
--   released  given up in released_epoch; never handed out again in that epoch
--   free      released in an earlier epoch and proven clean by the start-up
--             sweep; may be handed out again
-- allocated_epoch / released_epoch name the container lifetime (execid.Epoch).
CREATE TABLE IF NOT EXISTS exec_identities (
    uid             INTEGER PRIMARY KEY CHECK (uid > 0 AND uid < 65536),
    task_id         BIGINT,
    conversation_id BIGINT,
    state           TEXT NOT NULL CHECK (state IN ('active','released','free')),
    allocated_epoch TEXT NOT NULL,
    allocated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at     TIMESTAMPTZ,
    released_epoch  TEXT,
    CONSTRAINT exec_identities_active_scope CHECK (
        state <> 'active' OR ((task_id IS NOT NULL) <> (conversation_id IS NOT NULL))),
    CONSTRAINT exec_identities_released_epoch CHECK (
        state = 'active' OR released_epoch IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS exec_identities_task_active
    ON exec_identities(task_id) WHERE state = 'active' AND task_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS exec_identities_conversation_active
    ON exec_identities(conversation_id) WHERE state = 'active' AND conversation_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS exec_identities_released
    ON exec_identities(released_epoch) WHERE state = 'released';
