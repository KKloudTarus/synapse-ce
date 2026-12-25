package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
)

// newLateCorrelation is the correlation service of one API replica whose clock is clock.
func newLateCorrelation(t *testing.T, f *identityFixture, clock func() time.Time) *correlationuc.Service {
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
		correlation.Config{Window: time.Hour, AllowedLateness: time.Minute, MaxPerIncident: 1000}, NewAuditLog(f.runtime), clock)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTransactionRunner(NewTenantTransactionRunner(f.runtime))
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	return svc
}

// storeLate stores a detection of eng-1 whose receipt time, its recorded_at, is receivedAt.
func storeLate(t *testing.T, f *identityFixture, id string, receivedAt time.Time) {
	t.Helper()
	detected := mig74Detection(t)
	detected.Observed = receivedAt.Add(-time.Second)
	if err := NewDetectionRecordRepository(f.runtime).AppendDetection(shared.WithTenant(t.Context(), "tenant-a"), detection.Record{ID: shared.ID(id), TenantID: "tenant-a", EngagementID: "eng-1",
		AssetID: "asset-1", AgentID: "agent:1", Detection: detected, EvidenceID: "ev-eng-1", BatchSeq: 1, RecordedAt: receivedAt}); err != nil {
		t.Error(err)
	}
}

// runLate takes steps as the run after a detection batch does, until a step of its own reports no work.
func runLate(t *testing.T, svc *correlationuc.Service) {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	for range 500 {
		res, err := svc.CorrelateEngagement(ctx, "agent:1", "eng-1")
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
	t.Error("the correlation run did not finish in 500 steps")
}

// lateBacklog lists the backlog of tenant-a once no run has advanced eng-1 for an hour.
func lateBacklog(t *testing.T, f *identityFixture) []shared.ID {
	t.Helper()
	if _, err := f.admin.Exec(t.Context(), `UPDATE correlation_checkpoints SET updated_at=now()-interval '1 hour' WHERE engagement_id='eng-1'`); err != nil {
		t.Fatal(err)
	}
	got, err := NewCorrelationStateRepository(f.runtime).ListCorrelationBacklog(shared.WithTenant(t.Context(), "tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// assignedOnce checks that exactly the given detections have an assignment and one incident event each.
func assignedOnce(t *testing.T, f *identityFixture, ids ...string) {
	t.Helper()
	count := func(q string) map[string]int {
		rows, err := f.admin.Query(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for rows.Next() {
			var id string
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				t.Fatal(err)
			}
			out[id] = n
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := map[string]int{}
	for _, id := range ids {
		want[id] = 1
	}
	// differ lists the detections whose count is not the wanted one.
	differ := func(got map[string]int) map[string]int {
		out := map[string]int{}
		for id := range want {
			if got[id] != 1 {
				out[id] = got[id]
			}
		}
		for id, n := range got {
			if want[id] == 0 {
				out[id] = n
			}
		}
		return out
	}
	if bad := differ(count(`SELECT signal_id, count(*) FROM correlation_assignments WHERE engagement_id='eng-1' GROUP BY 1`)); len(bad) != 0 {
		t.Errorf("assignments per detection differ for %v of %d, want one each", bad, len(ids))
	}
	if bad := differ(count(`SELECT payload->>'DetectionID', count(*) FROM incident_events WHERE tenant_id='tenant-a' AND COALESCE(payload->>'DetectionID','')<>'' GROUP BY 1`)); len(bad) != 0 {
		t.Errorf("incident events per detection differ for %v of %d, want one each", bad, len(ids))
	}
}

// Detections stored out of order: a replica whose clock is 1.5s slow stores a detection after a newer one
// was correlated, and its run assigns it. One left by a replica that stopped before its run puts the
// engagement in the backlog, and resuming it assigns that one too. Nothing is assigned twice, and a
// caught-up engagement is not in the backlog.
func TestCorrelationAssignsDetectionsStoredOutOfOrder(t *testing.T) {
	f := newIdentityFixture(t)
	seedBacklogEngagement(t, f, "tenant-a", "eng-1")
	base := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	fast := newLateCorrelation(t, f, func() time.Time { return time.Now().UTC() })
	slow := newLateCorrelation(t, f, func() time.Time { return time.Now().UTC().Add(-1500 * time.Millisecond) })

	storeLate(t, f, "b", base)
	runLate(t, fast)
	storeLate(t, f, "a", base.Add(-1600*time.Millisecond)) // received 0.1s before b by the slow replica
	runLate(t, slow)
	assignedOnce(t, f, "a", "b")
	if got := lateBacklog(t, f); len(got) != 0 {
		t.Fatalf("backlog of a caught-up engagement = %v, want none", got)
	}

	storeLate(t, f, "z", base.Add(-time.Second)) // its replica stopped before its run
	if got := lateBacklog(t, f); !reflect.DeepEqual(got, []shared.ID{"eng-1"}) {
		t.Fatalf("backlog with z waiting = %v, want eng-1", got)
	}
	runLate(t, fast) // the resumed run
	assignedOnce(t, f, "a", "b", "z")
	if got := lateBacklog(t, f); len(got) != 0 {
		t.Fatalf("backlog after the resumed run = %v, want none", got)
	}

	// Beyond the lookback a detection waits until a newer one arrives, as the guide says.
	storeLate(t, f, "beyond", base.Add(-correlation.LateStoreWindow-time.Second))
	if got := lateBacklog(t, f); len(got) != 0 {
		t.Fatalf("backlog with a detection beyond the lookback = %v, want none", got)
	}
	storeLate(t, f, "n", base.Add(time.Second))
	runLate(t, fast)
	assignedOnce(t, f, "a", "b", "beyond", "n", "z")
}

// detectionRowsRead runs EXPLAIN ANALYZE of the backlog for tenant-a under the runtime role and returns how
// many scans of detections it made and how many rows they read.
func detectionRowsRead(t *testing.T, f *identityFixture) (int, float64) {
	t.Helper()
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
	return scans, read
}

// A caught-up engagement whose detections all have assignments is not in the backlog, and the listing reads
// only the detections of the lookback before its completed position. One unassigned detection inside the
// lookback puts it in the backlog.
func TestCorrelationBacklogReadsOnlyTheLookbackOfACaughtUpEngagement(t *testing.T) {
	f := newIdentityFixture(t)
	const detections = 3000
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Hour)
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", start)
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
		SELECT tenant_id,'n'||lpad(n::text,6,'0'),engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at+n*interval '1 second'
		FROM detections, generate_series(1,$1::int) n`, detections-1); err != nil {
		t.Fatal(err)
	}
	last := correlation.SourcePosition{RecordedAt: start.Add((detections - 1) * time.Second), ID: shared.ID(fmt.Sprintf("n%06d", detections-1))}
	seedCheckpoint(t, f, "tenant-a", "eng-1", false, last, start)
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO correlation_assignments(tenant_id,engagement_id,signal_id,incident_id,asset_id,entity_id,occurred_at,outcome)
		SELECT tenant_id,engagement_id,id,'inc-1',asset_id,host_id,observed_at,'attached' FROM detections WHERE engagement_id='eng-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	window := float64(correlation.LateStoreWindow / time.Second)
	if scans, read := detectionRowsRead(t, f); scans == 0 || read > window+2 {
		t.Fatalf("%d scans of detections read %.0f of %d rows, want at most %.0f", scans, read, detections, window+2)
	}
	if got := lateBacklog(t, f); len(got) != 0 {
		t.Fatalf("backlog of a caught-up engagement = %v, want none", got)
	}

	if _, err := f.admin.Exec(t.Context(), `INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
		SELECT tenant_id,'late',engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,$1
		FROM detections WHERE id='d000'`, last.RecordedAt.Add(-correlation.LateStoreWindow/2)); err != nil {
		t.Fatal(err)
	}
	if got := lateBacklog(t, f); !reflect.DeepEqual(got, []shared.ID{"eng-1"}) {
		t.Fatalf("backlog with a detection stored behind the completed position = %v, want eng-1", got)
	}
}

// Three API replicas whose clocks differ by up to 2s, the agreement the leader lease already needs, store
// short bursts into one engagement at once, and each runs the correlation after its burst. The replica with
// the slowest clock sends its last burst once the others are done, so the engagement goes quiet after it.
// Every detection ends with one assignment and one incident event, and the engagement is not in the backlog.
func TestReplicasWhoseClocksDifferLoseNoDetection(t *testing.T) {
	f := newIdentityFixture(t)
	seedBacklogEngagement(t, f, "tenant-a", "eng-1")
	const bursts, perBurst = 20, 3
	offsets := []time.Duration{0, -50 * time.Millisecond, -2 * time.Second}
	var want []string
	var all, others sync.WaitGroup
	for replica, offset := range offsets {
		clock := func() time.Time { return time.Now().UTC().Truncate(time.Microsecond).Add(offset - time.Hour) }
		svc := newLateCorrelation(t, f, clock)
		for burst := range bursts {
			for i := range perBurst {
				want = append(want, fmt.Sprintf("r%d-%02d-%d", replica, burst, i))
			}
		}
		slowest := replica == len(offsets)-1
		if !slowest {
			others.Add(1)
		}
		all.Go(func() {
			if !slowest {
				defer others.Done()
			}
			for burst := range bursts {
				if slowest && burst == bursts-1 {
					others.Wait()
				}
				for i := range perBurst {
					storeLate(t, f, fmt.Sprintf("r%d-%02d-%d", replica, burst, i), clock())
				}
				runLate(t, svc)
			}
		})
	}
	all.Wait()
	assignedOnce(t, f, want...)
	if got := lateBacklog(t, f); len(got) != 0 {
		t.Fatalf("backlog after every replica finished = %v, want none", got)
	}
}

// assignStored gives the listed detections of an engagement an assignment, as a completed snapshot does.
func assignStored(t *testing.T, f *identityFixture, engagement shared.ID, ids ...string) {
	t.Helper()
	if _, err := f.admin.Exec(t.Context(), `INSERT INTO correlation_assignments(tenant_id,engagement_id,signal_id,incident_id,asset_id,entity_id,occurred_at,outcome)
		SELECT tenant_id,engagement_id,id,'inc-'||id,asset_id,host_id,observed_at,'attached' FROM detections WHERE engagement_id=$1 AND id=ANY($2::text[])`, engagement.String(), ids); err != nil {
		t.Fatal(err)
	}
}

func TestCorrelationLateProbe(t *testing.T) {
	f := newIdentityFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", now.Add(-correlation.LateStoreWindow), now)
	seedCheckpoint(t, f, "tenant-a", "eng-1", false, correlation.SourcePosition{RecordedAt: now, ID: "d001"}, now)
	assignStored(t, f, "eng-1", "d001")
	repo := NewCorrelationStateRepository(f.runtime)
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	upper := correlation.SourcePosition{RecordedAt: now, ID: "d001"}
	check := func(want bool) {
		t.Helper()
		got, err := repo.HasLateCorrelationDetection(ctx, "eng-1", upper, now)
		if err != nil || got != want {
			t.Fatalf("probe = %v, %v, want %v", got, err, want)
		}
	}
	check(true)
	assignStored(t, f, "eng-1", "d000")
	check(false)
	other := shared.WithTenant(t.Context(), "tenant-b")
	if got, err := repo.HasLateCorrelationDetection(other, "eng-1", upper, now); err != nil || got {
		t.Fatalf("cross-tenant probe = %v, %v", got, err)
	}
}

// The backlog lists an engagement whose completed snapshot has an unassigned detection at most
// LateStoreWindow before its position, and no other one.
func TestCorrelationBacklogListsDetectionsStoredBehindTheCompletedPosition(t *testing.T) {
	f := newIdentityFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	old := now.Add(-time.Hour)
	behind := func(tenant, engagement shared.ID, completedAt, behindAt time.Time, assigned ...string) {
		t.Helper()
		seedBacklogEngagement(t, f, tenant, engagement, behindAt, completedAt) // d000 is behind, d001 completed
		seedCheckpoint(t, f, tenant, engagement, false, correlation.SourcePosition{RecordedAt: completedAt, ID: "d001"}, old)
		assignStored(t, f, engagement, append([]string{"d001"}, assigned...)...)
	}
	behind("tenant-a", "stored-behind", old, old.Add(-3*time.Second))
	behind("tenant-a", "same-instant", old, old)
	behind("tenant-a", "at-the-edge", old, old.Add(-correlation.LateStoreWindow))
	// None of these waits.
	behind("tenant-a", "assigned", old, old.Add(-3*time.Second), "d000")
	behind("tenant-a", "beyond", old, old.Add(-correlation.LateStoreWindow-time.Microsecond))
	behind("tenant-a", "expired", old, old.Add(-3*time.Second))
	if _, err := f.admin.Exec(t.Context(), `UPDATE detections SET expires_at=$1 WHERE engagement_id='expired' AND id='d000'`, old); err != nil {
		t.Fatal(err)
	}
	behind("tenant-a", "just-received", now.Add(-5*time.Second), now.Add(-8*time.Second)) // its own run is about to correlate it
	behind("tenant-b", "other-tenant", old, old.Add(-3*time.Second))

	repo := NewCorrelationStateRepository(f.runtime)
	for tenant, want := range map[shared.ID][]shared.ID{
		"tenant-a": {"at-the-edge", "same-instant", "stored-behind"},
		"tenant-b": {"other-tenant"},
	} {
		got, err := repo.ListCorrelationBacklog(shared.WithTenant(t.Context(), tenant))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("backlog of %s = %v, %v; want %v", tenant, got, err, want)
		}
	}
}
