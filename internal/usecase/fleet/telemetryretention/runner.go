// Package telemetryretention expires accepted raw batch events (#2052). The shipped agent ingest path
// writes every accepted event to telemetry_batch_events; without this runner the table grows for the
// life of the deployment.
//
// The runner walks each tenant in bounded steps. The store's delete statement keeps every event a
// detection provenance transition references, so the runner cannot remove causal telemetry by
// choosing a wrong cutoff or skipping a check.
package telemetryretention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	// DefaultInterval is the pause between two retention runs.
	DefaultInterval = 15 * time.Minute
	// DefaultBatchSize is the number of events one step examines.
	DefaultBatchSize = 1000
	// DefaultTenantBudget bounds the time one run spends on one tenant, so a tenant with a large
	// backlog yields to the others. The tenant's cursor carries the remaining work to the next run.
	DefaultTenantBudget = time.Minute
)

// Config sets the retention window and the per-run bounds. Zero BatchSize and TenantBudget take the
// defaults.
type Config struct {
	Retention    time.Duration
	BatchSize    int
	TenantBudget time.Duration
}

// Runner expires batch events tenant by tenant. One run at a time owns the cursor map.
type Runner struct {
	tenants   ports.TenantLister
	store     ports.TelemetryBatchRetentionStore
	footprint ports.TelemetryBatchFootprintReader
	audit     ports.AuditLogger
	clock     ports.Clock
	log       *slog.Logger
	cfg       Config
	sweep     chan struct{}
	cursors   map[shared.ID]ports.TelemetryBatchCursor
}

// New validates the dependencies and the bounds. footprint is optional; with it each run logs the
// table's size.
func New(tenants ports.TenantLister, store ports.TelemetryBatchRetentionStore, footprint ports.TelemetryBatchFootprintReader,
	audit ports.AuditLogger, clock ports.Clock, log *slog.Logger, cfg Config) (*Runner, error) {
	if tenants == nil || store == nil || audit == nil || clock == nil || log == nil {
		return nil, fmt.Errorf("%w: telemetry batch retention is missing a dependency", shared.ErrValidation)
	}
	if cfg.Retention <= 0 {
		return nil, fmt.Errorf("%w: telemetry batch retention must be positive", shared.ErrValidation)
	}
	if cfg.BatchSize == 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.BatchSize < 0 || cfg.BatchSize > ports.MaxTelemetryBatchExpiryLimit {
		return nil, fmt.Errorf("%w: telemetry batch retention batch size must be between 1 and %d", shared.ErrValidation, ports.MaxTelemetryBatchExpiryLimit)
	}
	if cfg.TenantBudget == 0 {
		cfg.TenantBudget = DefaultTenantBudget
	}
	if cfg.TenantBudget < 0 {
		return nil, fmt.Errorf("%w: telemetry batch retention tenant budget must be positive", shared.ErrValidation)
	}
	return &Runner{
		tenants: tenants, store: store, footprint: footprint, audit: audit, clock: clock, log: log, cfg: cfg,
		sweep: make(chan struct{}, 1), cursors: map[shared.ID]ports.TelemetryBatchCursor{},
	}, nil
}

// Report sums one run over every tenant.
type Report struct {
	Cutoff   time.Time
	Tenants  int
	Examined int
	Deleted  int
	Retained int
}

// RunOnce expires events received before now minus the retention window. A tenant that fails is
// logged and skipped; the run goes on with the next tenant and returns the joined errors.
func (r *Runner) RunOnce(ctx context.Context) (Report, error) {
	select {
	case r.sweep <- struct{}{}:
		defer func() { <-r.sweep }()
	case <-ctx.Done():
		return Report{}, ctx.Err()
	}
	report := Report{Cutoff: r.clock.Now().UTC().Add(-r.cfg.Retention)}
	tenantIDs, err := r.tenants.ListTenantIDs(ctx)
	if err != nil {
		return report, fmt.Errorf("list telemetry retention tenants: %w", err)
	}
	// A tenant that no longer exists owns no cursor.
	live := make(map[shared.ID]ports.TelemetryBatchCursor, len(tenantIDs))
	for _, id := range tenantIDs {
		if cursor, ok := r.cursors[id]; ok {
			live[id] = cursor
		}
	}
	r.cursors = live

	var errs []error
	for _, tenantID := range tenantIDs {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if tenantID.IsZero() {
			continue
		}
		tenantCtx := shared.WithTenant(ctx, tenantID)
		step, err := r.sweepTenant(tenantCtx, tenantID, report.Cutoff)
		report.Tenants++
		report.Examined += step.Examined
		report.Deleted += step.Deleted
		report.Retained += step.Retained
		if step.Deleted > 0 {
			if aerr := r.audit.Record(tenantCtx, ports.AuditEntry{
				Actor: "system:telemetry-retention", Action: "telemetry.batch_retention", Target: tenantID.String(),
				At: r.clock.Now().UTC(),
				Metadata: map[string]string{
					"cutoff":   report.Cutoff.Format(time.RFC3339Nano),
					"examined": fmt.Sprint(step.Examined), "deleted": fmt.Sprint(step.Deleted), "retained": fmt.Sprint(step.Retained),
				},
			}); aerr != nil {
				r.log.Error("telemetry batch retention could not be audited", "tenant", tenantID, "deleted", step.Deleted, "err", aerr)
				errs = append(errs, fmt.Errorf("audit telemetry batch retention for tenant %s: %w", tenantID, aerr))
			}
		}
		if err != nil {
			r.log.Error("telemetry batch retention failed", "tenant", tenantID, "deleted", step.Deleted, "err", err)
			errs = append(errs, fmt.Errorf("telemetry batch retention for tenant %s: %w", tenantID, err))
		}
	}
	return report, errors.Join(errs...)
}

// sweepTenant runs bounded steps from the tenant's cursor until the window is exhausted or the tenant
// budget ends. An exhausted window resets the cursor, so the next run starts from the oldest event and
// picks up any event that committed behind the cursor.
func (r *Runner) sweepTenant(ctx context.Context, tenantID shared.ID, cutoff time.Time) (Report, error) {
	budgetCtx, cancel := context.WithTimeout(ctx, r.cfg.TenantBudget)
	defer cancel()
	var out Report
	cursor := r.cursors[tenantID]
	for {
		if budgetCtx.Err() != nil {
			return out, ctx.Err()
		}
		res, err := r.store.ExpireBatchEvents(budgetCtx, ports.TelemetryBatchExpiry{Cutoff: cutoff, After: cursor, Limit: r.cfg.BatchSize})
		if err != nil {
			if budgetCtx.Err() != nil && ctx.Err() == nil {
				// The budget ended inside a step; the step rolled back and the cursor stands.
				return out, nil
			}
			return out, err
		}
		out.Examined += res.Examined
		out.Deleted += res.Deleted
		out.Retained += res.Retained
		if res.Done {
			delete(r.cursors, tenantID)
			return out, nil
		}
		if res.Next.Equal(cursor) {
			// A full step that did not advance would loop forever on the same window.
			return out, fmt.Errorf("%w: telemetry batch retention cursor did not advance", shared.ErrConflict)
		}
		cursor = res.Next
		r.cursors[tenantID] = cursor
	}
}

// RunPeriodic runs once at start and then every interval until ctx ends.
func (r *Runner) RunPeriodic(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		r.runAndLog(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runner) runAndLog(ctx context.Context) {
	report, err := r.RunOnce(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		r.log.Error("telemetry batch retention run failed", "err", err)
	}
	attrs := []any{"cutoff", report.Cutoff, "tenants", report.Tenants, "examined", report.Examined, "deleted", report.Deleted, "retained", report.Retained}
	if r.footprint != nil {
		if fp, ferr := r.footprint.BatchEventFootprint(ctx); ferr != nil {
			r.log.Warn("telemetry batch event footprint unavailable", "err", ferr)
		} else {
			attrs = append(attrs, "table_rows", fp.Rows, "table_bytes", fp.Bytes)
		}
	}
	r.log.Info("telemetry batch retention run completed", attrs...)
}
