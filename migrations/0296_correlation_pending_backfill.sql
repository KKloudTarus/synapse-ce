-- +goose NO TRANSACTION
-- +goose Up
-- Each checkpoint and its rows commit together. Triggers cover new writes behind the cursor.
CREATE TABLE IF NOT EXISTS correlation_pending_backfill_progress (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL DEFAULT '',
    signal_id TEXT NOT NULL DEFAULT ''
);
REVOKE ALL ON correlation_pending_backfill_progress FROM PUBLIC;
INSERT INTO correlation_pending_backfill_progress (tenant_id)
SELECT id FROM tenants WHERE id <> '' ORDER BY id LIMIT 1
ON CONFLICT DO NOTHING;

-- +goose StatementBegin
DO $$
DECLARE
    current_tenant TEXT;
    last_engagement TEXT;
    last_signal TEXT;
    next_engagement TEXT;
    next_signal TEXT;
    next_tenant TEXT;
BEGIN
    LOOP
        SELECT tenant_id, engagement_id, signal_id INTO current_tenant, last_engagement, last_signal
        FROM correlation_pending_backfill_progress WHERE singleton;
        EXIT WHEN NOT FOUND;
        PERFORM set_config('app.current_tenant', current_tenant, true);
        WITH batch AS MATERIALIZED (
            SELECT tenant_id, engagement_id, id, recorded_at FROM detections
            WHERE tenant_id = current_tenant AND (engagement_id,id) > (last_engagement,last_signal)
            ORDER BY engagement_id,id LIMIT 1000
        ), inserted AS (
            INSERT INTO correlation_pending_detections (tenant_id, engagement_id, signal_id, recorded_at)
            SELECT b.tenant_id, b.engagement_id, b.id, b.recorded_at FROM batch b
            WHERE NOT EXISTS (SELECT 1 FROM correlation_assignments a WHERE a.tenant_id=b.tenant_id
                              AND a.engagement_id=b.engagement_id AND a.signal_id=b.id)
            ON CONFLICT DO NOTHING RETURNING 1
        )
        SELECT engagement_id,id INTO next_engagement,next_signal FROM batch ORDER BY engagement_id DESC,id DESC LIMIT 1;
        IF FOUND THEN
            UPDATE correlation_pending_backfill_progress SET engagement_id=next_engagement, signal_id=next_signal WHERE singleton;
        ELSE
            SELECT id INTO next_tenant FROM tenants WHERE id > current_tenant ORDER BY id LIMIT 1;
            IF FOUND THEN
                UPDATE correlation_pending_backfill_progress SET tenant_id=next_tenant, engagement_id='', signal_id='' WHERE singleton;
            ELSE
                DELETE FROM correlation_pending_backfill_progress WHERE singleton;
            END IF;
        END IF;
        COMMIT;
    END LOOP;
END $$;
-- +goose StatementEnd
DROP TABLE correlation_pending_backfill_progress;

-- +goose Down
SELECT 1;
