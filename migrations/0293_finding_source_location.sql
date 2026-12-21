-- +goose Up
ALTER TABLE findings ADD COLUMN source_location jsonb;

-- +goose Down
ALTER TABLE findings DROP COLUMN source_location;
