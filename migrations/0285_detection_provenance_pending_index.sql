-- +goose NO TRANSACTION
-- +goose Up
-- Reconciliation pages through a tenant's pending detections by engagement and detection id (#1819).
-- The primary key has that order but not the status, so a page read every complete row of the tenant
-- between two pending ones, and a pass over a tenant with few pending rows read the whole tenant. This
-- index holds the pending rows only, so a page reads the rows it returns.
--
-- It is built concurrently, so detection_provenance_current keeps accepting writes while it builds. A
-- build that fails or is cancelled leaves an invalid index: the next run drops that one (a short
-- ACCESS EXCLUSIVE lock, only on that path) and builds again. A valid index of the same name is kept,
-- so on a large table an operator can build it ahead of the upgrade with the CREATE statement below and
-- the migration only records it.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('detection_provenance_current_pending_idx') AND NOT indisvalid) THEN
        DROP INDEX detection_provenance_current_pending_idx;
    END IF;
END $$;
-- +goose StatementEnd
CREATE INDEX CONCURRENTLY IF NOT EXISTS detection_provenance_current_pending_idx
    ON detection_provenance_current (tenant_id, engagement_id, detection_id)
    WHERE status = 'pending';

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS detection_provenance_current_pending_idx;
