-- +goose NO TRANSACTION
-- +goose Up
-- Release retries must find tenant-owned holds after released_at is set.
-- A cancelled concurrent build can leave an invalid index behind.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('legal_holds_engagement_history_idx') AND NOT indisvalid) THEN
        DROP INDEX legal_holds_engagement_history_idx;
    END IF;
END $$;
-- +goose StatementEnd
CREATE INDEX CONCURRENTLY IF NOT EXISTS legal_holds_engagement_history_idx
    ON legal_holds (tenant_id, engagement_id);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS legal_holds_engagement_history_idx;
