-- +goose Up
-- Reads join detections and use an assignment anti-join because deletion or assignment can race this backfill.
-- +goose StatementBegin
DO $$
DECLARE t TEXT;
BEGIN
    FOR t IN SELECT id FROM tenants WHERE id <> '' LOOP
        PERFORM set_config('app.current_tenant', t, true);
        INSERT INTO correlation_pending_detections (tenant_id, engagement_id, signal_id, recorded_at)
        SELECT d.tenant_id, d.engagement_id, d.id, d.recorded_at
        FROM detections d
        WHERE d.tenant_id = t
          AND NOT EXISTS (SELECT 1 FROM correlation_assignments a
              WHERE a.tenant_id = d.tenant_id AND a.engagement_id = d.engagement_id AND a.signal_id = d.id)
        ON CONFLICT DO NOTHING;
    END LOOP;
    PERFORM set_config('app.current_tenant', '', true);
END $$;
-- +goose StatementEnd

-- +goose Down
-- The marker rows remain valid across rollback of the backfill.
SELECT 1;
