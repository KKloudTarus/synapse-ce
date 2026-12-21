-- +goose Up
-- Record how many results a recon tool reported before the scope filter, next to the in-scope
-- result_count. A succeeded run with result_count 0 is then readable as "the tool reported
-- nothing" or "everything it reported was out of scope". NULL means the outcome was not
-- recorded: failed runs, and every run stored before this migration. Older binaries never write
-- the column, so the expand step is additive and needs no backfill.
ALTER TABLE recon_runs ADD COLUMN observed_count INTEGER;
ALTER TABLE recon_runs ADD CONSTRAINT recon_runs_observed_count_check
    CHECK (observed_count IS NULL OR (status = 'succeeded' AND observed_count >= result_count AND result_count >= 0));

-- +goose Down
ALTER TABLE recon_runs DROP CONSTRAINT IF EXISTS recon_runs_observed_count_check;
ALTER TABLE recon_runs DROP COLUMN IF EXISTS observed_count;
