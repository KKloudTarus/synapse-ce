-- +goose Up
-- The container image that a document says it found a result in, '' for other targets and for earlier rows.
-- A constant default adds the columns without a rewrite, and an older binary can still insert.
SET LOCAL lock_timeout = '5s';
ALTER TABLE imported_findings
    ADD COLUMN image_platform       TEXT NOT NULL DEFAULT '',
    ADD COLUMN image_digest         TEXT NOT NULL DEFAULT '',
    ADD COLUMN image_index_digest   TEXT NOT NULL DEFAULT '',
    ADD COLUMN image_index_platform TEXT NOT NULL DEFAULT '';

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE imported_findings
    DROP COLUMN image_index_platform,
    DROP COLUMN image_index_digest,
    DROP COLUMN image_digest,
    DROP COLUMN image_platform;
