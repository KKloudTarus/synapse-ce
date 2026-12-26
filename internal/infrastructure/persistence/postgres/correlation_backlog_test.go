package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// seedBacklogEngagement stores an engagement of the tenant and one detection per given time, d000 first.
func seedBacklogEngagement(t *testing.T, f *identityFixture, tenant, engagement shared.ID, recordedAt ...time.Time) {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), tenant)
	evidence := "ev-" + engagement.String()
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO tenants(id,name) VALUES($1,$1) ON CONFLICT DO NOTHING`, []any{tenant.String()}},
		{`INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,$1)`, []any{engagement.String(), tenant.String()}},
		{`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
		   VALUES($1,$2,$3,'detection','deadbeef','','',$4,'agent:1',1)`, []any{evidence, tenant.String(), engagement.String(), []byte("{}")}},
	} {
		if _, err := f.admin.Exec(ctx, stmt.q, stmt.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	records := NewDetectionRecordRepository(f.runtime)
	for i, at := range recordedAt {
		detected := mig74Detection(t)
		detected.Observed = at
		if err := records.AppendDetection(ctx, detection.Record{ID: shared.ID(fmt.Sprintf("d%03d", i)), TenantID: tenant, EngagementID: engagement,
			AssetID: "asset-1", AgentID: "agent:1", Detection: detected, EvidenceID: shared.ID(evidence), BatchSeq: 1, RecordedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
}

// seedCheckpoint stores a checkpoint that was last advanced at updatedAt. A zero completed position means no
// completed snapshot; open leaves a snapshot in progress.
func seedCheckpoint(t *testing.T, f *identityFixture, tenant, engagement shared.ID, open bool, completed correlation.SourcePosition, updatedAt time.Time) {
	t.Helper()
	phase, digest, snapshotID := "", "", ""
	var snapshotAt any
	if open {
		phase, digest, snapshotID, snapshotAt = "source", "policy", "d000", updatedAt
	}
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO correlation_checkpoints(tenant_id,engagement_id,revision,phase,completed_recorded_at,completed_id,snapshot_recorded_at,snapshot_id,retention_as_of,policy_digest,updated_at)
		VALUES($1,$2,1,$3,$4,$5,$6,$7,$6,$8,$9)`, tenant.String(), engagement.String(), phase, nullableCorrelationTime(completed.RecordedAt), completed.ID.String(), snapshotAt, snapshotID, digest, updatedAt); err != nil {
		t.Fatal(err)
	}
}

// Under the row-level security role of a deployment, the backlog holds the tenant's engagements with work
// that nothing advances, the longest idle first, and nothing of another tenant.
func TestCorrelationBacklogListsOnlyTheTenantsIdleWork(t *testing.T) {
	f := newIdentityFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	old, older := now.Add(-time.Hour), now.Add(-2*time.Hour)
	done := func(at time.Time, id shared.ID) correlation.SourcePosition {
		return correlation.SourcePosition{RecordedAt: at, ID: id}
	}
	seedBacklogEngagement(t, f, "tenant-a", "never-started", old)
	seedBacklogEngagement(t, f, "tenant-a", "open-snapshot", old)
	seedCheckpoint(t, f, "tenant-a", "open-snapshot", true, correlation.SourcePosition{}, older)
	seedBacklogEngagement(t, f, "tenant-a", "behind", older, old)
	seedCheckpoint(t, f, "tenant-a", "behind", false, done(older, "d000"), old)
	seedBacklogEngagement(t, f, "tenant-a", "behind-same-instant", old, old)
	seedCheckpoint(t, f, "tenant-a", "behind-same-instant", false, done(old, "d000"), old.Add(time.Minute))
	// None of these waits.
	seedBacklogEngagement(t, f, "tenant-a", "no-detections")
	seedBacklogEngagement(t, f, "tenant-a", "just-arrived", now)
	seedBacklogEngagement(t, f, "tenant-a", "in-progress", old)
	seedCheckpoint(t, f, "tenant-a", "in-progress", true, correlation.SourcePosition{}, now)
	seedBacklogEngagement(t, f, "tenant-a", "caught-up", older, old)
	seedCheckpoint(t, f, "tenant-a", "caught-up", false, done(old, "d001"), old)
	assignStored(t, f, "caught-up", "d000", "d001")
	seedBacklogEngagement(t, f, "tenant-a", "expired", old)
	if _, err := f.admin.Exec(t.Context(), `UPDATE detections SET expires_at=$1 WHERE engagement_id='expired'`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(t.Context(), `UPDATE detections SET expires_at=$1 WHERE engagement_id='open-snapshot'`, old); err != nil {
		t.Fatal(err)
	}
	// A closed engagement is resumed only once its correlation has started.
	seedBacklogEngagement(t, f, "tenant-a", "completed-never-started", old)
	seedBacklogEngagement(t, f, "tenant-a", "archived-never-started", old)
	seedBacklogEngagement(t, f, "tenant-a", "completed-behind", older, old)
	seedCheckpoint(t, f, "tenant-a", "completed-behind", false, done(older, "d000"), old.Add(2*time.Minute))
	seedBacklogEngagement(t, f, "tenant-a", "active-never-started", old)
	for engagement, status := range map[string]engagement.Status{
		"never-started": engagement.StatusDraft, "active-never-started": engagement.StatusActive,
		"completed-never-started": engagement.StatusCompleted, "completed-behind": engagement.StatusCompleted,
		"archived-never-started": engagement.StatusArchived,
	} {
		if _, err := f.admin.Exec(t.Context(), `UPDATE engagements SET status=$2 WHERE id=$1`, engagement, string(status)); err != nil {
			t.Fatal(err)
		}
	}
	seedBacklogEngagement(t, f, "tenant-b", "other-tenant", old)

	repo := NewCorrelationStateRepository(f.runtime)
	for tenant, want := range map[shared.ID][]shared.ID{
		"tenant-a": {"active-never-started", "never-started", "open-snapshot", "behind", "behind-same-instant", "completed-behind"},
		"tenant-b": {"other-tenant"},
	} {
		got, err := repo.ListCorrelationBacklog(shared.WithTenant(t.Context(), tenant))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("backlog of %s = %v, %v; want %v", tenant, got, err, want)
		}
	}
	if _, err := repo.ListCorrelationBacklog(t.Context()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("backlog without a tenant = %v, want ErrValidation", err)
	}

	// One correlation step by an operator starts a closed engagement, and the passes continue it once idle.
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	if _, err := newBacklogCorrelation(t, f).CorrelateEngagement(ctx, "operator", "completed-never-started"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(t.Context(), `UPDATE correlation_checkpoints SET updated_at=$1 WHERE engagement_id='completed-never-started'`, older.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ListCorrelationBacklog(ctx); err != nil || !slices.Contains(got, "completed-never-started") {
		t.Fatalf("backlog after a manual step = %v, %v; want completed-never-started in it", got, err)
	}
}

// A caught-up engagement costs the listing none of its detections: it looks only past the completed position.
func TestCorrelationBacklogDoesNotReadCaughtUpDetections(t *testing.T) {
	f := newIdentityFixture(t)
	const detections = 3000
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Hour)
	seedBacklogEngagement(t, f, "tenant-a", "caught-up", start)
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
		SELECT tenant_id,'n'||lpad(n::text,6,'0'),engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at+n*interval '1 second'
		FROM detections, generate_series(1,$1::int) n`, detections-1); err != nil {
		t.Fatal(err)
	}
	seedCheckpoint(t, f, "tenant-a", "caught-up", false,
		correlation.SourcePosition{RecordedAt: start.Add((detections - 1) * time.Second), ID: shared.ID(fmt.Sprintf("n%06d", detections-1))}, start)
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO correlation_assignments(tenant_id,engagement_id,signal_id,incident_id,asset_id,entity_id,occurred_at,outcome)
		SELECT tenant_id,engagement_id,id,'inc-1',asset_id,host_id,observed_at,'attached' FROM detections WHERE engagement_id='caught-up'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}

	var raw []byte
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	if err := WithContextTenant(ctx, f.runtime, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+correlationBacklogSQL, "tenant-a").Scan(&raw)
	}); err != nil {
		t.Fatal(err)
	}
	type node struct {
		Relation string  `json:"Relation Name"`
		Rows     float64 `json:"Actual Rows"`
		Loops    float64 `json:"Actual Loops"`
		Filtered float64 `json:"Rows Removed by Filter"`
		Recheck  float64 `json:"Rows Removed by Index Recheck"`
		Plans    []node  `json:"Plans"`
	}
	var plan []struct {
		Plan node `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		t.Fatalf("plan: %v\n%s", err, raw)
	}
	scans, read := 0, 0.0
	var walk func(node)
	walk = func(n node) {
		if n.Relation == "detections" {
			scans, read = scans+1, read+(n.Rows+n.Filtered+n.Recheck)*n.Loops
		}
		for _, child := range n.Plans {
			walk(child)
		}
	}
	walk(plan[0].Plan)
	if read > 10 {
		t.Fatalf("%d scans of detections read %.0f of %d rows\n%s", scans, read, detections, raw)
	}
}

// newBacklogCorrelation is the correlation service of one process over the fixture's runtime role.
func newBacklogCorrelation(t *testing.T, f *identityFixture) *correlationuc.Service {
	t.Helper()
	return newAuditedCorrelation(t, f, NewAuditLog(f.runtime))
}

func newAuditedCorrelation(t *testing.T, f *identityFixture, audit ports.AuditLogger) *correlationuc.Service {
	t.Helper()
	provenance, err := NewDetectionProvenanceRepository(f.runtime)
	if err != nil {
		t.Fatal(err)
	}
	incidents, err := incidentuc.NewService(NewIncidentEventRepository(f.runtime))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := correlationuc.NewService(NewDetectionRecordRepository(f.runtime), provenance, NewEndpointTimelineRepository(f.runtime), NewCorrelationStateRepository(f.runtime), NewCorrelationStateRepository(f.runtime), incidents, nil,
		correlation.Config{Window: time.Hour, AllowedLateness: time.Minute, MaxPerIncident: 100, PageSize: 7}, audit, func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(NewTenantTransactionRunner(f.runtime))
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	return svc
}

// Two processes, each with its own service, resume the same engagement at once after a restart left its
// snapshot open. Every detection gets one assignment and one incident event, and the backlog is empty.
func TestTwoProcessesDrainOneCorrelationBacklog(t *testing.T) {
	f := newIdentityFixture(t)
	const detections = 60
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	at := make([]time.Time, detections)
	for i := range at {
		at[i] = start.Add(time.Duration(i) * time.Second)
	}
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", at...)
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	state := NewCorrelationStateRepository(f.runtime)
	stopped := newBacklogCorrelation(t, f)
	for range 2 { // begins the snapshot and stages its first page, then the process stops
		if _, err := stopped.CorrelateEngagement(ctx, "agent:1", "eng-1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.admin.Exec(ctx, `UPDATE correlation_checkpoints SET updated_at=now()-interval '1 hour'`); err != nil {
		t.Fatal(err)
	}

	processes := []*correlationuc.Service{newBacklogCorrelation(t, f), newBacklogCorrelation(t, f)}
	for _, svc := range processes { // both look before either runs, because a step makes the engagement busy
		if waiting, err := svc.Backlog(ctx); err != nil || !reflect.DeepEqual(waiting, []shared.ID{"eng-1"}) {
			t.Fatalf("backlog after the restart = %v, %v; want eng-1", waiting, err)
		}
	}
	var wg sync.WaitGroup
	for _, svc := range processes {
		wg.Go(func() {
			for range 500 {
				res, err := svc.CorrelateEngagement(ctx, "system:test", "eng-1")
				if errors.Is(err, shared.ErrConflict) {
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				if res.Phase == "" && !res.HasMore {
					return
				}
			}
			t.Error("the backlog did not drain in 500 steps")
		})
	}
	wg.Wait()

	var assigned, attached, distinct int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM correlation_assignments WHERE engagement_id='eng-1'`).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if err := f.admin.QueryRow(ctx, `SELECT count(*), count(DISTINCT payload->>'DetectionID') FROM incident_events WHERE tenant_id='tenant-a' AND COALESCE(payload->>'DetectionID','')<>''`).Scan(&attached, &distinct); err != nil {
		t.Fatal(err)
	}
	if assigned != detections || attached != detections || distinct != detections {
		t.Fatalf("assignments %d, incident events %d for %d detections; want %d of each", assigned, attached, distinct, detections)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE correlation_checkpoints SET updated_at=now()-interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if waiting, err := state.ListCorrelationBacklog(ctx); err != nil || len(waiting) != 0 {
		t.Fatalf("backlog after the drain = %v, %v; want none", waiting, err)
	}
}
