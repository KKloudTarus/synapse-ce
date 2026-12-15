// Package telemetryretention expires accepted raw batch events. The shipped agent ingest path writes
// every accepted event to telemetry_batch_events; without this runner the table grows for the life of
// the deployment.
//
// The runner walks each tenant in bounded steps. The store's delete statement keeps every event a
// detection provenance transition references, so the runner cannot remove causal telemetry by
// choosing a wrong cutoff or skipping a check.
//
// Every deleting step commits its audit obligation with the deletion. The runner delivers that
// obligation to the audit chain and acknowledges it; an obligation whose delivery failed, whose
// tenant budget ended first, or whose worker stopped first, stays pending and is delivered at the
// start of the tenant's next sweep (and by the fleet audit reconciler, which drains the same intent
// table).
//
// One tenant budget bounds the tenant's whole pass: pending deliveries, the steps and the delivery
// of each step's obligation. A blocked audit sink or store holds up that tenant only.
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

// ErrStepOutcomeUnknown marks a step the tenant budget cut off. The store may have committed the
// step, and its audit obligation with it, before the acknowledgement was lost, so the runner cannot
// tell a rollback from a commit. The cursor stands, and a committed obligation stays pending for the
// next pass.
var ErrStepOutcomeUnknown = errors.New("telemetry batch retention step outcome unknown")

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
	audit     ports.IdempotentAuditLogger
	clock     ports.Clock
	log       *slog.Logger
	cfg       Config
	sweep     chan struct{}
	cursors   map[shared.ID]ports.TelemetryBatchCursor
}

// New validates the dependencies and the bounds. footprint is optional; with it each run logs the
// table's size.
func New(tenants ports.TenantLister, store ports.TelemetryBatchRetentionStore, footprint ports.TelemetryBatchFootprintReader,
	audit ports.IdempotentAuditLogger, clock ports.Clock, log *slog.Logger, cfg Config) (*Runner, error) {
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
		step, tenantErrs := r.runTenant(ctx, tenantID, report.Cutoff)
		report.Tenants++
		report.Examined += step.Examined
		report.Deleted += step.Deleted
		report.Retained += step.Retained
		errs = append(errs, tenantErrs...)
	}
	return report, errors.Join(errs...)
}

// runTenant runs one tenant's pass under one budget. Obligations an earlier run committed but could
// not deliver go first, so a lost audit write is recovered from the committed counts before new
// deletions add more. Work the budget cuts off stays pending or under the cursor for the next run.
func (r *Runner) runTenant(ctx context.Context, tenantID shared.ID, cutoff time.Time) (Report, []error) {
	passCtx, cancel := context.WithTimeout(shared.WithTenant(ctx, tenantID), r.cfg.TenantBudget)
	defer cancel()
	var errs []error
	if derr := r.deliverPending(passCtx); derr != nil {
		r.log.Error("pending telemetry batch retention audits could not be delivered", "tenant", tenantID, "err", derr)
		errs = append(errs, fmt.Errorf("deliver pending telemetry batch retention audits for tenant %s: %w", tenantID, derr))
	}
	step, sweepErrs := r.sweepTenant(passCtx, ctx, tenantID, cutoff)
	return step, append(errs, sweepErrs...)
}

// deliverPending delivers the tenant's retention obligations that are still pending. Obligations of
// other fleet actions are left to the fleet audit reconciler.
func (r *Runner) deliverPending(ctx context.Context) error {
	pending, err := r.store.ListPendingFleetAudits(ctx)
	if err != nil {
		return fmt.Errorf("list pending audits: %w", err)
	}
	var errs []error
	for _, intent := range pending {
		if intent.Entry.Action != ports.TelemetryBatchRetentionAuditAction {
			continue
		}
		if ctx.Err() != nil {
			// The tenant budget ended; the rest stay pending for the next pass.
			break
		}
		if err := r.deliver(ctx, intent); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// deliver appends one obligation to the audit chain and only then acknowledges it. RecordOnce dedupes
// on the obligation's idempotency key, so a delivery repeated after a lost acknowledgement adds no
// second entry.
func (r *Runner) deliver(ctx context.Context, intent ports.FleetAuditIntent) error {
	if err := r.audit.RecordOnce(ctx, intent.Entry); err != nil {
		return fmt.Errorf("record retention audit %s: %w", intent.ID, err)
	}
	if err := r.store.AcknowledgeFleetAudit(ctx, intent.ID); err != nil {
		return fmt.Errorf("acknowledge retention audit %s: %w", intent.ID, err)
	}
	return nil
}

// sweepTenant runs bounded steps from the tenant's cursor until the window is exhausted or the tenant
// budget ends, and delivers each deleting step's committed obligation right after the step. An
// exhausted window resets the cursor, so the next run starts from the oldest event and picks up any
// event that committed behind the cursor. budgetCtx carries the tenant budget; ctx is the run's own
// context, which tells a budget that ended from a run that was cancelled.
func (r *Runner) sweepTenant(budgetCtx, ctx context.Context, tenantID shared.ID, cutoff time.Time) (Report, []error) {
	var (
		out  Report
		errs []error
	)
	fail := func(err error) (Report, []error) {
		r.log.Error("telemetry batch retention failed", "tenant", tenantID, "deleted", out.Deleted, "err", err)
		return out, append(errs, fmt.Errorf("telemetry batch retention for tenant %s: %w", tenantID, err))
	}
	cursor := r.cursors[tenantID]
	for {
		if budgetCtx.Err() != nil {
			// The budget ended between steps: every step so far committed and the cursor carries the
			// rest of the window to the next run.
			if err := ctx.Err(); err != nil {
				return out, append(errs, err)
			}
			return out, errs
		}
		res, err := r.store.ExpireBatchEvents(budgetCtx, ports.TelemetryBatchExpiry{
			Cutoff: cutoff, After: cursor, Limit: r.cfg.BatchSize, AuditAt: r.clock.Now().UTC(),
		})
		if err != nil {
			if budgetCtx.Err() != nil && ctx.Err() == nil {
				// The budget ended inside the step. A lost commit acknowledgement looks the same as a
				// rollback here, so the error is kept and marked unknown. The cursor stands: a step
				// that did commit is examined again next run and deletes nothing new.
				err = fmt.Errorf("%w: %w", ErrStepOutcomeUnknown, err)
			}
			return fail(err)
		}
		out.Examined += res.Examined
		out.Deleted += res.Deleted
		out.Retained += res.Retained
		if res.Deleted > 0 {
			if res.Audit == nil {
				// A deletion without its committed obligation would be an unaudited deletion.
				return fail(fmt.Errorf("%w: telemetry batch retention deleted %d events without an audit obligation", shared.ErrConflict, res.Deleted))
			}
			if derr := r.deliverCommitted(budgetCtx, tenantID, *res.Audit); derr != nil {
				errs = append(errs, fmt.Errorf("audit telemetry batch retention for tenant %s: %w", tenantID, derr))
			}
		}
		if res.Done {
			delete(r.cursors, tenantID)
			return out, errs
		}
		if res.Next.Equal(cursor) {
			// A full step that did not advance would loop forever on the same window.
			return fail(fmt.Errorf("%w: telemetry batch retention cursor did not advance", shared.ErrConflict))
		}
		cursor = res.Next
		r.cursors[tenantID] = cursor
	}
}

// deliverCommitted delivers one obligation a step just committed. The obligation is durable before
// this runs, so a budget that already ended only defers it: it stays pending and the next pass
// delivers it. A delivery that fails also leaves it pending, and is reported.
func (r *Runner) deliverCommitted(ctx context.Context, tenantID shared.ID, intent ports.FleetAuditIntent) error {
	if ctx.Err() != nil {
		r.log.Warn("telemetry batch retention audit left pending for the next pass", "tenant", tenantID, "obligation", intent.ID, "deleted", intent.Entry.Metadata["deleted"])
		return nil
	}
	if err := r.deliver(ctx, intent); err != nil {
		r.log.Error("telemetry batch retention could not be audited yet", "tenant", tenantID, "obligation", intent.ID, "deleted", intent.Entry.Metadata["deleted"], "err", err)
		return err
	}
	return nil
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
