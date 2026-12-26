-- +goose Up
SET LOCAL lock_timeout = '5s';

CREATE TABLE correlation_pending_detections (
    tenant_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    signal_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, engagement_id, signal_id)
);
CREATE INDEX idx_correlation_pending_position
    ON correlation_pending_detections (tenant_id, engagement_id, recorded_at, signal_id);
CALL synapse_enable_tenant_rls('correlation_pending_detections');

-- The trigger performs only the operation tied to the parent row and restores the caller's tenant.
-- +goose StatementBegin
CREATE FUNCTION synapse_correlation_pending_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE previous_tenant TEXT := current_setting('app.current_tenant', true);
BEGIN
    PERFORM set_config('app.current_tenant', NEW.tenant_id, true);
    INSERT INTO public.correlation_pending_detections (tenant_id, engagement_id, signal_id, recorded_at)
    VALUES (NEW.tenant_id, NEW.engagement_id, NEW.id, NEW.recorded_at)
    ON CONFLICT (tenant_id, engagement_id, signal_id)
    DO UPDATE SET recorded_at = EXCLUDED.recorded_at;
    PERFORM set_config('app.current_tenant', coalesce(previous_tenant, ''), true);
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION synapse_correlation_pending_assign() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE previous_tenant TEXT := current_setting('app.current_tenant', true);
BEGIN
    PERFORM set_config('app.current_tenant', NEW.tenant_id, true);
    DELETE FROM public.correlation_pending_detections
     WHERE tenant_id = NEW.tenant_id AND engagement_id = NEW.engagement_id AND signal_id = NEW.signal_id;
    PERFORM set_config('app.current_tenant', coalesce(previous_tenant, ''), true);
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION synapse_correlation_pending_delete() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE previous_tenant TEXT := current_setting('app.current_tenant', true);
BEGIN
    PERFORM set_config('app.current_tenant', OLD.tenant_id, true);
    DELETE FROM public.correlation_pending_detections
     WHERE tenant_id = OLD.tenant_id AND engagement_id = OLD.engagement_id AND signal_id = OLD.id;
    PERFORM set_config('app.current_tenant', coalesce(previous_tenant, ''), true);
    RETURN OLD;
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION synapse_correlation_pending_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION synapse_correlation_pending_assign() FROM PUBLIC;
REVOKE ALL ON FUNCTION synapse_correlation_pending_delete() FROM PUBLIC;
CREATE TRIGGER correlation_pending_detection_insert AFTER INSERT ON detections
    FOR EACH ROW EXECUTE FUNCTION synapse_correlation_pending_insert();
CREATE TRIGGER correlation_pending_detection_delete AFTER DELETE ON detections
    FOR EACH ROW EXECUTE FUNCTION synapse_correlation_pending_delete();
CREATE TRIGGER correlation_pending_assignment_insert AFTER INSERT ON correlation_assignments
    FOR EACH ROW EXECUTE FUNCTION synapse_correlation_pending_assign();

-- +goose Down
DROP TRIGGER correlation_pending_assignment_insert ON correlation_assignments;
DROP TRIGGER correlation_pending_detection_delete ON detections;
DROP TRIGGER correlation_pending_detection_insert ON detections;
DROP FUNCTION synapse_correlation_pending_assign();
DROP FUNCTION synapse_correlation_pending_delete();
DROP FUNCTION synapse_correlation_pending_insert();
DROP TABLE correlation_pending_detections;
