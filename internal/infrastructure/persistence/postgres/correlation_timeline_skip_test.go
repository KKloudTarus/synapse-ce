package postgres

import (
	"bytes"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/endpoint"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
)

// citeTimelineEvents stores the Received provenance of a seeded detection of agent:1 on asset-1.
func citeTimelineEvents(t *testing.T, f *identityFixture, detectionID shared.ID, at time.Time, events ...shared.ID) {
	t.Helper()
	provenance, err := NewDetectionProvenanceRepository(f.runtime)
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]fleetagent.TelemetryReference, len(events))
	for i, event := range events {
		refs[i] = fleetagent.TelemetryReference{StreamID: "stream-1", Epoch: 1, Sequence: uint64(i + 1), EventID: event, Digest: "digest"}
	}
	current := detectionprovenance.Current{TenantID: "tenant-a", EngagementID: "eng-1", DetectionID: detectionID, Status: detectionprovenance.StatusPending, PendingInput: []byte("{}"), UpdatedAt: at}
	received := detectionprovenance.Transition{TenantID: "tenant-a", EngagementID: "eng-1", DetectionID: detectionID, Sequence: 1, Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending, AgentID: "agent:1", AssetID: "asset-1", OccurredAt: at, TelemetryRefs: refs}
	if err := provenance.AdmitPending(shared.WithTenant(t.Context(), "tenant-a"), current, received); err != nil {
		t.Fatal(err)
	}
}

func storeTimelineEvent(t *testing.T, f *identityFixture, tenant, asset, agent, event shared.ID, at time.Time) {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), tenant)
	if _, err := f.admin.Exec(ctx, `INSERT INTO fleet_assets(id,tenant_id,kind,"key",name) VALUES($1,$2,'host',$1,$1) ON CONFLICT DO NOTHING`, asset.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	entry := endpoint.TimelineEntry{TenantID: tenant, AssetID: asset, SourceAgentID: agent, EntityKind: endpoint.EntityProcess, EntityID: "process-1", EventID: event, OccurredAt: at, Kind: endpoint.TimelineProcessExit, Summary: "exit"}
	if err := NewEndpointTimelineRepository(f.runtime).AppendTimeline(ctx, []endpoint.TimelineEntry{entry}); err != nil {
		t.Fatal(err)
	}
}

func drainCorrelation(t *testing.T, svc *correlationuc.Service) {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	for range 100 {
		result, err := svc.CorrelateEngagement(ctx, "system:test", "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		if result.Phase == "" && !result.HasMore {
			return
		}
	}
	t.Fatal("the engagement did not become idle in 100 steps")
}

func queryStrings(t *testing.T, f *identityFixture, sql string) []string {
	t.Helper()
	rows, err := f.admin.Query(t.Context(), sql)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	assignedSignalsSQL  = `SELECT signal_id FROM correlation_assignments WHERE tenant_id='tenant-a' AND engagement_id='eng-1' ORDER BY signal_id COLLATE "C"`
	createdIncidentsSQL = `SELECT DISTINCT incident_id FROM incident_events WHERE tenant_id='tenant-a' ORDER BY incident_id`
	skippedTimelinesSQL = `SELECT metadata->>'timeline_skipped' FROM audit_log WHERE action='fleet.correlate_engagement' AND metadata->>'timeline_skipped'<>'0'`
)

// An earlier release left a snapshot open that it refused on every step: its first detections cite a missing
// event, one event twice, an event of another agent, an event stored before the agent was recorded, and an
// event that only another tenant holds. The first run after the upgrade gives every detection its assignment,
// and only the last one has its timeline.
func TestBlockedCorrelationSnapshotRecoversWithoutTheUnusableTimelines(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	at := make([]time.Time, 6)
	for i := range at {
		at[i] = start.Add(time.Duration(i) * time.Second)
	}
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", at...)
	seedBacklogEngagement(t, f, "tenant-b", "eng-2")
	citeTimelineEvents(t, f, "d000", at[0], "missing")
	citeTimelineEvents(t, f, "d001", at[1], "twice", "twice")
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:1", "twice", start)
	citeTimelineEvents(t, f, "d002", at[2], "own", "other-agent")
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:1", "own", start)
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:2", "other-agent", start)
	citeTimelineEvents(t, f, "d003", at[3], "unattributed")
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "", "unattributed", start)
	citeTimelineEvents(t, f, "d004", at[4], "other-tenant")
	storeTimelineEvent(t, f, "tenant-b", "asset-2", "agent:1", "other-tenant", start)
	citeTimelineEvents(t, f, "d005", at[5], "stored")
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:1", "stored", start)
	// The digest of newBacklogCorrelation's settings, computed outside Go.
	if _, err := f.admin.Exec(ctx, `INSERT INTO correlation_checkpoints(tenant_id,engagement_id,revision,phase,snapshot_recorded_at,snapshot_id,retention_as_of,policy_digest,updated_at)
		VALUES('tenant-a','eng-1',1,'source',$1,'d005',$1,'edfbdc9af95da3068645d990a7dc4b8f111cae80d22f60196a63f80a83426d31',$1)`, at[5]); err != nil {
		t.Fatal(err)
	}

	svc := newBacklogCorrelation(t, f)
	var logs bytes.Buffer
	svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	if waiting, err := svc.Backlog(ctx); err != nil || !reflect.DeepEqual(waiting, []shared.ID{"eng-1"}) {
		t.Fatalf("backlog = %v, %v; want the blocked engagement", waiting, err)
	}
	drainCorrelation(t, svc)
	want := []string{"d000", "d001", "d002", "d003", "d004", "d005", "timeline:d005:stored"}
	if got := queryStrings(t, f, assignedSignalsSQL); !reflect.DeepEqual(got, want) {
		t.Fatalf("assigned signals = %v, want %v", got, want)
	}
	if got := queryStrings(t, f, skippedTimelinesSQL); !reflect.DeepEqual(got, []string{"5"}) {
		t.Fatalf("audit entries with skipped timelines = %v, want one with 5", got)
	}
	for _, line := range []string{"detection=d000 reason=missing_event", "detection=d001 reason=contradictory", "detection=d002 reason=contradictory", "detection=d003 reason=contradictory", "detection=d004 reason=missing_event"} {
		if strings.Count(logs.String(), line) != 1 {
			t.Fatalf("log misses %q:\n%s", line, logs.String())
		}
	}

	// The missing event is stored after all. A new detection starts a snapshot that reads d000 again: the
	// event is not added, no incident is opened for it, and the skips are not reported again.
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:1", "missing", start.Add(-24*time.Hour))
	incidents := queryStrings(t, f, createdIncidentsSQL)
	logs.Reset()
	if _, err := f.admin.Exec(ctx, `INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
		SELECT tenant_id,'d006',engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at+interval '1 second' FROM detections WHERE id='d005'`); err != nil {
		t.Fatal(err)
	}
	drainCorrelation(t, svc)
	want = []string{"d000", "d001", "d002", "d003", "d004", "d005", "d006", "timeline:d005:stored"}
	if got := queryStrings(t, f, assignedSignalsSQL); !reflect.DeepEqual(got, want) {
		t.Fatalf("assigned signals after the late event = %v, want %v", got, want)
	}
	if got := queryStrings(t, f, createdIncidentsSQL); !reflect.DeepEqual(got, incidents) || logs.Len() != 0 || len(queryStrings(t, f, skippedTimelinesSQL)) != 1 {
		t.Fatalf("incidents %v, before %v; repeated reports:\n%s", got, incidents, logs.String())
	}
}

// A detection received just now waits for its event, also in another process, and uses it once it is stored.
func TestCorrelationWaitsForATimelineEventThatArrivesLate(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedBacklogEngagement(t, f, "tenant-a", "eng-1", now)
	citeTimelineEvents(t, f, "d000", now, "late")
	if _, err := newBacklogCorrelation(t, f).CorrelateEngagement(ctx, "agent:1", "eng-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := newBacklogCorrelation(t, f).CorrelateEngagement(ctx, "agent:1", "eng-1"); !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "missing causal endpoint timeline event: detection d000 cites 1, 0 are stored; waiting until") {
		t.Fatalf("step before the event is stored = %v, want a conflict that names the wait", err)
	}
	storeTimelineEvent(t, f, "tenant-a", "asset-1", "agent:1", "late", now)
	drainCorrelation(t, newBacklogCorrelation(t, f))
	if got, want := queryStrings(t, f, assignedSignalsSQL), []string{"d000", "timeline:d000:late"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("assigned signals = %v, want %v", got, want)
	}
	if got := queryStrings(t, f, skippedTimelinesSQL); len(got) != 0 {
		t.Fatalf("audit counts skipped timelines %v, want none", got)
	}
}
