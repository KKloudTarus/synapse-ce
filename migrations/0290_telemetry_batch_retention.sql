-- +goose NO TRANSACTION
-- +goose Up
-- #2052 retention for accepted raw batch events. telemetry_batch_events grew without bound: 0109 and
-- 0122 call the rows expirable, but nothing expired them.
--
-- received_at is the server's insert time. Retention runs on it and never on observed_at, which the
-- agent asserts. Rows that exist before this migration take the migration time, so they get the full
-- retention window from the upgrade onward. The default is evaluated once, so adding the column does
-- not rewrite the table, and the UPDATE trigger from 0122 does not fire. Binaries that predate this
-- column keep inserting without it and get the default.
ALTER TABLE telemetry_batch_events
    ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Both indexes are built concurrently, so ingest and detection admission keep writing while they
-- build. A build that fails or is cancelled leaves an invalid index: the next run drops that one (a
-- short ACCESS EXCLUSIVE lock, only on that path) and builds again. A valid index of the same name is
-- kept, so on a large table an operator can build it ahead of the upgrade with the CREATE statement
-- below and the migration only records it.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('telemetry_batch_events_retention_idx') AND NOT indisvalid) THEN
        DROP INDEX telemetry_batch_events_retention_idx;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('detection_provenance_transitions_telemetry_refs_idx') AND NOT indisvalid) THEN
        DROP INDEX detection_provenance_transitions_telemetry_refs_idx;
    END IF;
END $$;
-- +goose StatementEnd

-- One retention step walks a tenant's events in received order from a cursor. The key columns after
-- received_at make that order total, so one pass examines each event at most once. An event that
-- commits behind the cursor (its transaction started earlier) waits for the next pass.
CREATE INDEX CONCURRENTLY IF NOT EXISTS telemetry_batch_events_retention_idx
    ON telemetry_batch_events (tenant_id, received_at, agent_id, stream_id, epoch, sequence, event_id);

-- The retention guard asks whether any provenance transition references an event. Only the received
-- transition carries references; every other transition stores JSON null (or the column default, an
-- empty array) and stays out of the index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS detection_provenance_transitions_telemetry_refs_idx
    ON detection_provenance_transitions USING gin (telemetry_refs jsonb_path_ops)
    WHERE telemetry_refs <> '[]'::jsonb AND telemetry_refs <> 'null'::jsonb;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS detection_provenance_transitions_telemetry_refs_idx;
DROP INDEX CONCURRENTLY IF EXISTS telemetry_batch_events_retention_idx;
ALTER TABLE telemetry_batch_events DROP COLUMN IF EXISTS received_at;
