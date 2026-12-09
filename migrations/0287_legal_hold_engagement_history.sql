-- +goose NO TRANSACTION
-- +goose Up
-- Release retries must find tenant-owned holds after released_at is set.
-- A cancelled concurrent build can leave an invalid index behind.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('legal_holds_engagement_history_idx') AND NOT indisvalid) THEN
        -- Do not queue a blocking DDL lock in front of active hold requests.
        LOCK TABLE legal_holds IN ACCESS EXCLUSIVE MODE NOWAIT;
        DROP INDEX legal_holds_engagement_history_idx;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION USING ERRCODE = '55P03',
        MESSAGE = 'The invalid legal hold history index could not be removed immediately.',
        HINT = 'Retry the migration, or drop the invalid index with DROP INDEX CONCURRENTLY legal_holds_engagement_history_idx outside a transaction first.';
END $$;
-- +goose StatementEnd
CREATE INDEX CONCURRENTLY IF NOT EXISTS legal_holds_engagement_history_idx
    ON legal_holds (tenant_id, engagement_id);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS legal_holds_engagement_history_idx;
