-- +goose Up
-- The retention sweep thins the warm window by deleting every other event of a batch. A hunt computed its
-- sample rate only from the rows that survive inside its window, so a window that held only dropped events
-- returned no rows and reported itself complete. The sweep now records each thinned batch as a Sampled loss
-- with the observed-time span of the events it dropped, and a hunt that overlaps the span reports the
-- window sampled. telemetry_losses accepted only 'truncated' and 'dropped'; this admits 'sampled'.
--
-- dropped_idx lists the batch indexes the sweep deleted. Ingest refuses to store a redelivered copy of
-- exactly those events, so the next sweep cannot drop and count them a second time, while an index the
-- store never held (the service can admit a prefix of a batch and a later delivery a longer one) is
-- stored and thinned normally. Agent-reported losses keep the empty default.
--
-- Backward compatible: binaries that predate this change never write 'sampled' and never name dropped_idx,
-- and a binary that reads the table passes the disposition through. The new constraint is a superset of
-- the old one, so every existing row passes it. Rebuilding it scans telemetry_losses once under the
-- migration's lock; the table holds one row per lossy batch, not one per event. The column default is a
-- constant, so adding it rewrites no row.
ALTER TABLE telemetry_losses DROP CONSTRAINT IF EXISTS telemetry_losses_disposition_check;
ALTER TABLE telemetry_losses
    ADD CONSTRAINT telemetry_losses_disposition_check
    CHECK (disposition IN ('truncated', 'dropped', 'sampled'));
ALTER TABLE telemetry_losses ADD COLUMN IF NOT EXISTS dropped_idx integer[] NOT NULL DEFAULT '{}';

-- Each admitted batch is a prefix. When temporary expiry records are pruned, a sampled loss remembers
-- the highest expired index to prevent double counting while allowing a longer prefix. Existing losses
-- and pre-upgrade warm events provide no historical index information, so nothing is backfilled.
ALTER TABLE telemetry_losses ADD COLUMN IF NOT EXISTS expired_through integer NOT NULL DEFAULT -1;

-- carried_kept counts warm survivors of a batch that expired before the batch had a Sampled loss. The
-- sweep moves the count onto the batch's oldest remaining row, and the batch's first loss adds it to its
-- kept count, so the totals do not depend on whether a survivor expires before or after the sweep that
-- drops its neighbour. Binaries that predate this change never name the column. The default is a
-- constant, so adding it rewrites no row of telemetry_events.
ALTER TABLE telemetry_events ADD COLUMN IF NOT EXISTS carried_kept integer NOT NULL DEFAULT 0;

-- telemetry_expired_survivors keeps that count when the batch has no row left to carry it: every stored
-- row of the batch expired before its first Sampled loss. A later delivery can extend the accepted prefix
-- of the batch, and the sweep that drops one of the new events then records the first loss with this
-- count. expired_idx lists the indexes that expired, so ingest refuses a redelivered copy of an expired
-- event the way it refuses a thinned one. asset_id binds the count to the original asset even when no
-- event remains. Guards age out after one warm period unless a live batch still needs its carry or
-- requires reconciliation. Drain older writers and sweepers before enabling the new retention path.
CREATE TABLE IF NOT EXISTS telemetry_expired_survivors (
    tenant_id    TEXT NOT NULL REFERENCES tenants(id),
    host_id      TEXT NOT NULL,
    asset_id     TEXT NOT NULL,
    class        TEXT NOT NULL,
    seq          BIGINT NOT NULL,
    carried_kept INT NOT NULL DEFAULT 0 CHECK (carried_kept >= 0),
    expired_idx  INTEGER[] NOT NULL DEFAULT '{}',
    recorded_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, host_id, class, seq)
);
CREATE INDEX IF NOT EXISTS idx_telemetry_expired_survivors_recorded
    ON telemetry_expired_survivors (tenant_id, recorded_at);
CALL synapse_enable_tenant_rls('telemetry_expired_survivors');

-- +goose Down
-- The narrower constraint refuses 'sampled', so the rollback deletes those rows first. A binary from before
-- 0292 never reads them, and converting one to 'dropped' would report thinned events as lost data.
-- telemetry_losses forces RLS and the migration owner is subject to it: with no tenant set the DELETE sees
-- no row and the constraint then fails on every tenant's 'sampled' row. The rollback lifts FORCE for the
-- DELETE and restores it in the same transaction.
ALTER TABLE telemetry_losses NO FORCE ROW LEVEL SECURITY;
DELETE FROM telemetry_losses WHERE disposition = 'sampled';
ALTER TABLE telemetry_losses FORCE ROW LEVEL SECURITY;
DROP TABLE IF EXISTS telemetry_expired_survivors;
ALTER TABLE telemetry_events DROP COLUMN IF EXISTS carried_kept;
ALTER TABLE telemetry_losses DROP COLUMN IF EXISTS expired_through;
ALTER TABLE telemetry_losses DROP COLUMN IF EXISTS dropped_idx;
ALTER TABLE telemetry_losses DROP CONSTRAINT IF EXISTS telemetry_losses_disposition_check;
ALTER TABLE telemetry_losses
    ADD CONSTRAINT telemetry_losses_disposition_check
    CHECK (disposition IN ('truncated', 'dropped'));
