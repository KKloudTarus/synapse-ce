-- +goose NO TRANSACTION
-- +goose Up
-- Retention for accepted raw batch events. telemetry_batch_events grew without bound: 0109 and
-- 0122 call the rows expirable, but nothing expired them.
--
-- received_at is the server's insert time. Retention runs on it and never on observed_at, which the
-- agent asserts. Rows that exist before this migration take the migration time, so they get the full
-- retention window from the upgrade onward. The default is evaluated once, so adding the column does
-- not rewrite the table, and the UPDATE trigger from 0122 does not fire. Binaries that predate this
-- column keep inserting without it and get the default.
ALTER TABLE telemetry_batch_events
    ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- The index is built concurrently, so ingest keeps writing while it builds. A build that fails or is
-- cancelled leaves an invalid index: the next run drops it (a short ACCESS EXCLUSIVE lock, only on
-- that path) and builds again. A valid index of the same name is kept, so on a large table an operator
-- can build it ahead of the upgrade with the CREATE statement below and the migration only records it.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('telemetry_batch_events_retention_idx') AND NOT indisvalid) THEN
        DROP INDEX telemetry_batch_events_retention_idx;
    END IF;
END $$;
-- +goose StatementEnd

-- One retention step walks a tenant's events in received order from a cursor. The key columns after
-- received_at make that order total, so one pass examines each event at most once. An event that
-- commits behind the cursor (its transaction started earlier) waits for the next pass.
CREATE INDEX CONCURRENTLY IF NOT EXISTS telemetry_batch_events_retention_idx
    ON telemetry_batch_events (tenant_id, received_at, agent_id, stream_id, epoch, sequence, event_id);

-- The retention guard needs no index on telemetry_refs. Under RLS the planner cannot use one for jsonb
-- containment, which is not leakproof, so a step reads the tenant's referencing transitions once
-- instead.

-- Order every reference writer, including older binaries, against the worker's exclusive
-- tenant lock. The AFTER trigger runs after RLS checks and holds the shared lock until commit.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION synapse_lock_telemetry_references() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('telemetry-batch-retention:' || NEW.tenant_id, 0));
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER telemetry_reference_retention_lock
    AFTER INSERT ON detection_provenance_transitions
    FOR EACH ROW WHEN (jsonb_typeof(NEW.telemetry_refs) = 'array' AND NEW.telemetry_refs <> '[]'::jsonb)
    EXECUTE FUNCTION synapse_lock_telemetry_references();

-- +goose Down
DROP TRIGGER IF EXISTS telemetry_reference_retention_lock ON detection_provenance_transitions;
DROP FUNCTION IF EXISTS synapse_lock_telemetry_references();
DROP INDEX CONCURRENTLY IF EXISTS telemetry_batch_events_retention_idx;
ALTER TABLE telemetry_batch_events DROP COLUMN IF EXISTS received_at;
