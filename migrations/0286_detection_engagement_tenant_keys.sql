-- +goose NO TRANSACTION
-- +goose Up
-- A detection row must name an engagement of its own tenant (#1825). detections (0074) and the two
-- provenance tables (0117) reference engagements(id) alone. PostgreSQL checks a foreign key as the table
-- owner, outside row-level security, so that key accepted a row of tenant A that named tenant B's
-- engagement: tenant B could then not delete its engagement, and the ingest answer told the agent whether
-- the id existed in any tenant. Detection ingest now refuses such a batch before it writes. These keys
-- refuse the row itself, as 0066 does for evidence and 0140 for correlation state.
--
-- The keys are NOT VALID: every row written from now on is checked, and no existing row is read. A row
-- written before the ingest check may name another tenant's engagement. Validating would fail on it, and
-- would read engagements across tenants with that table's forced RLS lifted, so such a row stays for an
-- operator to inspect. A legitimate batch always wrote the agent's tenant with an engagement of that
-- tenant, so a binary older than this release keeps working while the migration applies.
--
-- Each key is added in its own transaction, which takes engagements first and then one detection table,
-- both SHARE ROW EXCLUSIVE, for milliseconds. One transaction over two detection tables could deadlock
-- with ingest, which writes detection_provenance_current and detection_provenance_transitions in both
-- orders. Taking engagements first matches an engagement delete, which locks it before its children. A
-- lock wait over 5 s fails the step; the file runs again from the start and skips a key already present.
-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    LOCK TABLE engagements IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'detection_provenance_current'::regclass
                   AND conname = 'fk_detection_provenance_current_engagement_tenant') THEN
        ALTER TABLE detection_provenance_current ADD CONSTRAINT fk_detection_provenance_current_engagement_tenant
            FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE RESTRICT NOT VALID;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    LOCK TABLE engagements IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'detection_provenance_transitions'::regclass
                   AND conname = 'fk_detection_provenance_transitions_engagement_tenant') THEN
        ALTER TABLE detection_provenance_transitions ADD CONSTRAINT fk_detection_provenance_transitions_engagement_tenant
            FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE RESTRICT NOT VALID;
    END IF;
END $$;
-- +goose StatementEnd

-- detections already cascades from engagements(id); its tenant key cascades the same way, so deleting an
-- engagement still removes its retention-bounded projection rather than being refused by the new key.
-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    LOCK TABLE engagements IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'detections'::regclass
                   AND conname = 'fk_detections_engagement_tenant') THEN
        ALTER TABLE detections ADD CONSTRAINT fk_detections_engagement_tenant
            FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE NOT VALID;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Dropping a key locks engagements ACCESS EXCLUSIVE, which stops every read of it, so each drop waits at
-- most 5 s for that lock rather than queueing behind a long transaction.
-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    ALTER TABLE detections DROP CONSTRAINT IF EXISTS fk_detections_engagement_tenant;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    ALTER TABLE detection_provenance_transitions DROP CONSTRAINT IF EXISTS fk_detection_provenance_transitions_engagement_tenant;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    SET LOCAL lock_timeout = '5s';
    ALTER TABLE detection_provenance_current DROP CONSTRAINT IF EXISTS fk_detection_provenance_current_engagement_tenant;
END $$;
-- +goose StatementEnd
