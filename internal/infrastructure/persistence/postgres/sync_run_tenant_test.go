package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilitysync"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestSyncRunDuplicateTenant(t *testing.T) {
	f := newAdvisorySnapshotPostgresFixture(t)
	runs := NewSyncRunStore(f.pool, idgen.RandomID{})
	ctx := shared.WithTenant(f.ctx, f.tenantID)
	other := shared.WithTenant(f.ctx, shared.DefaultTenant)
	if _, err := f.pool.Exec(ctx, `UPDATE vulnerability_sync_runs SET client_idempotency_key='private', checkpoint='{"cursor":"private"}' WHERE id=$1`, f.runID.String()); err != nil {
		t.Fatal(err)
	}
	req := ports.SyncRunStart{SourceID: f.sourceID, AdapterType: "oval", Mode: vulnerabilitysync.ModeFull, Trigger: "manual", Actor: "tester", JobKind: "vulnerability_sync", JobPayload: []byte("{}")}
	for _, key := range []string{"", "private"} {
		req.ClientIdempotencyKey = key
		if r, created, err := runs.Start(ctx, req); err != nil || created || r.ID != f.runID {
			t.Fatalf("own duplicate created=%t err=%v", created, err)
		}
		if r, created, err := runs.Start(other, req); !errors.Is(err, shared.ErrConflict) || created || !r.ID.IsZero() {
			t.Errorf("foreign duplicate key=%q created=%t returned=%s err=%v", key, created, r.ID, err)
		}
		if r, created, err := runs.RecoverStale(other, f.runID, time.Now().Add(time.Hour), req); err == nil || created || !r.ID.IsZero() {
			t.Errorf("foreign recovery key=%q created=%t returned=%s err=%v", key, created, r.ID, err)
		}
	}
	if r, err := runs.Get(ctx, f.runID); err != nil || r.State != vulnerabilitysync.StateQueued {
		t.Fatalf("owner run state=%s err=%v", r.State, err)
	}
}

func TestSyncStartUsesLatestCommittedCursor(t *testing.T) {
	f := newAdvisorySnapshotPostgresFixture(t)
	runs := NewSyncRunStore(f.pool, idgen.RandomID{})
	ctx := shared.WithTenant(f.ctx, f.tenantID)
	snapshot := []byte(`{"id":"` + f.sourceID.String() + `","adapter_type":"ghsa","key":"source","endpoint":"https://test.example","adapter_config":{},"version":1,"sync_mode":"incremental"}`)
	if _, err := f.pool.Exec(ctx, `UPDATE vulnerability_sync_runs SET source_snapshot=$2,adapter_type='ghsa',checkpoint='{"cursor":"resume"}',state='superseded',finished_at=now() WHERE id=$1`, f.runID.String(), snapshot); err != nil {
		t.Fatal(err)
	}
	req := ports.SyncRunStart{SourceID: f.sourceID, AdapterType: "ghsa", Mode: vulnerabilitysync.ModeIncremental, Trigger: "manual", Actor: "tester", JobKind: "vulnerability_sync", JobPayload: []byte("{}"), SourceSnapshot: snapshot}
	run, created, err := runs.Start(ctx, req)
	if err != nil || !created {
		t.Fatalf("created=%t err=%v", created, err)
	}
	defer func() {
		if _, err := f.pool.Exec(ctx, `DELETE FROM vulnerability_sync_runs WHERE id=$1`, run.ID.String()); err != nil {
			t.Error(err)
		}
		if _, err := f.pool.Exec(ctx, `DELETE FROM jobs WHERE id=$1`, run.DurableJobID); err != nil {
			t.Error(err)
		}
	}()
	if string(run.Checkpoint) != `{"cursor": "resume"}` {
		t.Errorf("checkpoint=%s", run.Checkpoint)
	}
}
