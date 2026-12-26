package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCorrelationIncidentAndCheckpointCommitAtomically(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	suffix := randHex(t)
	tenantID := shared.ID("corr-atomic-tenant-" + suffix)
	engagementID := shared.ID("corr-atomic-eng-" + suffix)
	incidentID := shared.ID("corr-atomic-inc-" + suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenantID.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,$1)`, engagementID.String(), tenantID.String()); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		conn, acquireErr := pool.Acquire(bg)
		if acquireErr != nil {
			return
		}
		defer conn.Release()
		if _, cleanupErr := conn.Exec(bg, `SET session_replication_role = replica`); cleanupErr != nil {
			return
		}
		defer conn.Exec(bg, `SET session_replication_role = origin`)
		_, _ = conn.Exec(bg, `DELETE FROM incident_events WHERE tenant_id=$1`, tenantID.String())
		_, _ = conn.Exec(bg, `DELETE FROM correlation_assignments WHERE tenant_id=$1`, tenantID.String())
		_, _ = conn.Exec(bg, `DELETE FROM correlation_active_sessions WHERE tenant_id=$1`, tenantID.String())
		_, _ = conn.Exec(bg, `DELETE FROM correlation_staged_signals WHERE tenant_id=$1`, tenantID.String())
		_, _ = conn.Exec(bg, `DELETE FROM correlation_checkpoints WHERE tenant_id=$1`, tenantID.String())
		_, _ = conn.Exec(bg, `DELETE FROM engagements WHERE id=$1`, engagementID.String())
		_, _ = conn.Exec(bg, `DELETE FROM tenants WHERE id=$1`, tenantID.String())
	})

	incidentEvents := NewIncidentEventRepository(pool)
	incidents, err := incidentuc.NewService(incidentEvents)
	if err != nil {
		t.Fatal(err)
	}
	state := NewCorrelationStateRepository(pool)
	runner := NewTenantTransactionRunner(pool)
	tenantCtx := shared.WithTenant(ctx, tenantID)
	at := time.Unix(1_800_000_000, 0).UTC()
	snapshot := correlation.SourcePosition{RecordedAt: at, ID: "snapshot-1"}
	started, err := state.BeginCorrelationSnapshot(tenantCtx, engagementID, 0, snapshot, at, "policy")
	if err != nil {
		t.Fatalf("begin snapshot: %v", err)
	}
	first := started
	first.Revision++
	first.Phase = correlation.PhaseConsume
	first.SourceCursor = snapshot
	signal := correlation.Signal{ID: "det-1", AssetID: "asset-1", EntityID: "process-1", OccurredAt: at, Severity: shared.SeverityHigh}
	if err := state.StageCorrelationSignals(tenantCtx, engagementID, started.Revision, first, []correlation.Signal{signal}); err != nil {
		t.Fatalf("stage snapshot: %v", err)
	}
	events := []incident.IncidentEvent{{
		IncidentID: incidentID, Kind: incident.EventCreated, At: at, Actor: "correlator",
		AssetID: "asset-1", Severity: shared.SeverityHigh, DetectionID: "det-1", Title: "correlated detection",
	}}
	assignment := correlation.Assignment{
		SignalID: "det-1", IncidentID: incidentID, AssetID: "asset-1", EntityID: "process-1",
		OccurredAt: at, Severity: shared.SeverityHigh, Outcome: correlation.AssignmentAttached,
	}
	next := first
	next.Revision++
	next.StagedCursor = correlation.SignalPosition{OccurredAt: at, ID: "det-1"}
	next.MaxObservedAt, next.Watermark = at, at.Add(-time.Minute)

	err = runner.Run(tenantCtx, tenantID, func(txCtx context.Context) error {
		if _, _, err := incidents.RecordCorrelation(txCtx, events); err != nil {
			return err
		}
		return state.CommitCorrelationConsume(txCtx, engagementID, 0, first, []correlation.Assignment{assignment}, nil, snapshot, false)
	})
	if !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale checkpoint transaction error=%v, want conflict", err)
	}
	if rolledBack, err := incidentEvents.LoadEvents(tenantCtx, incidentID); err != nil || len(rolledBack) != 0 {
		t.Fatalf("incident append survived checkpoint rollback: events=%v err=%v", rolledBack, err)
	}

	if err := runner.Run(tenantCtx, tenantID, func(txCtx context.Context) error {
		if _, _, err := incidents.RecordCorrelation(txCtx, events); err != nil {
			return err
		}
		return state.CommitCorrelationConsume(txCtx, engagementID, first.Revision, next, []correlation.Assignment{assignment}, nil, snapshot, false)
	}); err != nil {
		t.Fatalf("commit incident and checkpoint: %v", err)
	}
	committedEvents, err := incidentEvents.LoadEvents(tenantCtx, incidentID)
	if err != nil || len(committedEvents) != 1 {
		t.Fatalf("committed incident events=%v err=%v", committedEvents, err)
	}
	committedState, err := state.LoadCorrelationState(tenantCtx, engagementID, []shared.ID{"det-1"}, 100)
	if err != nil || committedState.Checkpoint.Revision != next.Revision || len(committedState.KnownSignalIDs) != 1 {
		t.Fatalf("committed correlation state=%+v err=%v", committedState, err)
	}
}

// flakyAudit fails after it wrote the entry, every second time and the first time.
type flakyAudit struct {
	ports.AuditLogger
	calls int
}

func (a *flakyAudit) Record(ctx context.Context, entry ports.AuditEntry) error {
	err := a.AuditLogger.Record(ctx, entry)
	if a.calls++; err == nil && a.calls%2 == 1 {
		return errors.New("audit unavailable")
	}
	return err
}

// A step whose audit entry cannot be written changes nothing, in each phase, and the next run repeats it. In
// the end every step has one entry and every detection one incident event.
func TestCorrelationStepIsRolledBackWithoutItsAuditEntry(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	at := make([]time.Time, 10)
	for i := range at {
		at[i] = start.Add(time.Duration(i) * time.Second)
	}
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", at...)
	stored := func() (revision, entries, events int, phase string) {
		t.Helper()
		if err := f.admin.QueryRow(ctx, `SELECT COALESCE(max(revision),0), COALESCE(max(phase),''),
			(SELECT count(*) FROM audit_log WHERE tenant_id='tenant-a' AND action='fleet.correlate_engagement'),
			(SELECT count(*) FROM incident_events WHERE tenant_id='tenant-a' AND COALESCE(payload->>'DetectionID','')<>'')
			FROM correlation_checkpoints WHERE engagement_id='eng-1'`).Scan(&revision, &phase, &entries, &events); err != nil {
			t.Fatal(err)
		}
		return
	}

	svc := newAuditedCorrelation(t, f, &flakyAudit{AuditLogger: NewAuditLog(f.runtime)})
	phases := map[string]bool{}
	for step := 1; ; step++ {
		if step > 20 {
			t.Fatal("the engagement did not become idle in 20 steps")
		}
		_, _, before, phase := stored()
		phases[phase] = true
		if _, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1"); err == nil {
			t.Fatalf("step %d in phase %q succeeded without its audit entry", step, phase)
		}
		if revision, entries, events, _ := stored(); revision != step-1 || entries != step-1 || events != before {
			t.Fatalf("step %d without its audit entry left revision %d, %d entries, %d incident events; want %d, %d, %d", step, revision, entries, events, step-1, step-1, before)
		}
		result, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		if revision, entries, _, _ := stored(); revision != step || entries != step {
			t.Fatalf("step %d has revision %d and %d audit entries", step, revision, entries)
		}
		if result.Phase == "" && !result.HasMore {
			break
		}
	}
	if len(phases) != 3 {
		t.Fatalf("phases = %v, want all three", phases)
	}
	if _, _, events, _ := stored(); events != len(at) {
		t.Fatalf("%d incident events for %d detections", events, len(at))
	}
}
