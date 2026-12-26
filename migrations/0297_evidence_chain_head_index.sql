-- +goose NO TRANSACTION
-- +goose Up
-- Every sealed link looks up the head of the engagement's chain: the row with the highest seq. No index had
-- that order, so the lookup read and sorted all links of the engagement to return one.
--
-- Row-level security adds a condition on tenant_id. The planner does not know that an engagement has one tenant,
-- so with many tenants it expects a handful of links, and sorts them when an index leaves tenant_id out.
--
-- The index is built concurrently, so evidence keeps accepting links while it builds. A build that fails or
-- is cancelled leaves an invalid index: the next run drops that one and builds again. That drop needs an ACCESS
-- EXCLUSIVE lock, and every seal queues behind a waiting one, so it gives up after 5 seconds and can be run
-- again. A valid index of the same name is kept, so on a large table an operator can build it ahead of the
-- upgrade with the CREATE statement below and the migration only records it. That build must be finished
-- first: an unfinished index looks the same as an invalid one.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('evidence_tenant_engagement_seq_idx') AND indrelid <> 'evidence'::regclass) THEN
        RAISE EXCEPTION 'evidence_tenant_engagement_seq_idx belongs to another table';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('evidence_tenant_engagement_seq_idx') AND NOT indisvalid) THEN
        SET LOCAL lock_timeout = '5s';
        DROP INDEX evidence_tenant_engagement_seq_idx;
    END IF;
END $$;
-- +goose StatementEnd
CREATE INDEX CONCURRENTLY IF NOT EXISTS evidence_tenant_engagement_seq_idx ON evidence (tenant_id, engagement_id, seq);

-- evidence_chain_link_uniq also starts with engagement_id and serves the reads and the foreign key checks that
-- have no tenant condition, so the index on engagement_id alone is not needed and sealing a link still maintains
-- the same number of indexes. An index built ahead with other columns must not cost the table its old one.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_index
                   WHERE indrelid = 'evidence'::regclass AND indexrelid = to_regclass('evidence_tenant_engagement_seq_idx')
                     AND indisvalid AND NOT indisunique AND pg_get_indexdef(indexrelid) LIKE '% USING btree (tenant_id, engagement_id, seq)') THEN
        RAISE EXCEPTION 'evidence_tenant_engagement_seq_idx is not a valid index on evidence (tenant_id, engagement_id, seq); drop it and run the migration again';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('idx_evidence_engagement')
                 AND (indrelid <> 'evidence'::regclass OR indisunique
                      OR pg_get_indexdef(indexrelid) NOT LIKE '% USING btree (engagement_id)')) THEN
        RAISE EXCEPTION 'idx_evidence_engagement is not the expected index on evidence';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS idx_evidence_engagement;

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('evidence_tenant_engagement_seq_idx')
                 AND (indrelid <> 'evidence'::regclass OR indisunique
                      OR pg_get_indexdef(indexrelid) NOT LIKE '% USING btree (tenant_id, engagement_id, seq)')) THEN
        RAISE EXCEPTION 'evidence_tenant_engagement_seq_idx is not the expected index on evidence';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('idx_evidence_engagement') AND indrelid <> 'evidence'::regclass) THEN
        RAISE EXCEPTION 'idx_evidence_engagement belongs to another table';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('idx_evidence_engagement') AND NOT indisvalid) THEN
        SET LOCAL lock_timeout = '5s';
        DROP INDEX idx_evidence_engagement;
    END IF;
END $$;
-- +goose StatementEnd
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_evidence_engagement ON evidence (engagement_id);
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_index
                   WHERE indexrelid = to_regclass('idx_evidence_engagement') AND indrelid = 'evidence'::regclass
                     AND indisvalid AND NOT indisunique
                     AND pg_get_indexdef(indexrelid) LIKE '% USING btree (engagement_id)') THEN
        RAISE EXCEPTION 'idx_evidence_engagement is not a valid index on evidence (engagement_id)';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS evidence_tenant_engagement_seq_idx;
