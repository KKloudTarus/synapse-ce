-- +goose Up
-- The retention sweep thins the warm window by deleting every other event of a batch. A hunt computed its
-- sample rate only from the rows that survive inside its window, so a window that held only dropped events
-- returned no rows and reported itself complete. The sweep now records each thinned batch as a Sampled loss
-- with the observed-time span of the events it dropped, and a hunt that overlaps the span reports the
-- window sampled. telemetry_losses accepted only 'truncated' and 'dropped'; this admits 'sampled'.
--
-- Backward compatible: binaries that predate this change never write 'sampled', and a binary that reads the
-- table passes the disposition through. The new constraint is a superset of the old one, so every existing
-- row passes it. Rebuilding it scans telemetry_losses once under the migration's lock; the table holds one
-- row per lossy batch, not one per event.
ALTER TABLE telemetry_losses DROP CONSTRAINT IF EXISTS telemetry_losses_disposition_check;
ALTER TABLE telemetry_losses
    ADD CONSTRAINT telemetry_losses_disposition_check
    CHECK (disposition IN ('truncated', 'dropped', 'sampled'));

-- +goose Down
-- The narrower constraint refuses 'sampled', so the rollback deletes those rows first. A binary from before
-- 0292 never reads them, and converting one to 'dropped' would report thinned events as lost data.
-- telemetry_losses forces RLS and the migration owner is subject to it: with no tenant set the DELETE sees
-- no row and the constraint then fails on every tenant's 'sampled' row. The rollback lifts FORCE for the
-- DELETE and restores it in the same transaction.
ALTER TABLE telemetry_losses NO FORCE ROW LEVEL SECURITY;
DELETE FROM telemetry_losses WHERE disposition = 'sampled';
ALTER TABLE telemetry_losses FORCE ROW LEVEL SECURITY;
ALTER TABLE telemetry_losses DROP CONSTRAINT IF EXISTS telemetry_losses_disposition_check;
ALTER TABLE telemetry_losses
    ADD CONSTRAINT telemetry_losses_disposition_check
    CHECK (disposition IN ('truncated', 'dropped'));
