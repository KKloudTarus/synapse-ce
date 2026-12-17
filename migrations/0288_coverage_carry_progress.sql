-- +goose Up
-- Only sensor reports spanning multiple pages need a durable resume point.
CREATE TABLE coverage_carry_progress (
    tenant_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    report_id TEXT NOT NULL,
    interval_us BIGINT NOT NULL CHECK (interval_us > 0),
    through_at TIMESTAMPTZ NOT NULL,
    complete BOOLEAN NOT NULL,
    PRIMARY KEY (tenant_id, host_id, report_id, interval_us),
    FOREIGN KEY (tenant_id, report_id) REFERENCES sensor_state_history(tenant_id, report_id)
);
CALL synapse_enable_tenant_rls('coverage_carry_progress');

-- +goose Down
-- The immutable observations and window revisions survive a cursor reset.
DROP TABLE coverage_carry_progress;
