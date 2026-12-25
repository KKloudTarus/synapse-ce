package correlationuc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/endpoint"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// stockCorrelation is what a deployment without correlation settings runs: the configuration
// defaults for window, lateness and incident cap, and zero bounds, which take their defaults.
func stockCorrelation() correlation.Config {
	return correlation.Config{Window: 30 * time.Minute, AllowedLateness: 5 * time.Minute, MaxPerIncident: 100}
}

// earlierStockPolicyDigest is the snapshot policy that earlier releases stored for stockCorrelation,
// when the per-detection default was 32: sha256("v1|30m0s|100|300000000000|100|500|32|500"),
// computed outside Go.
const earlierStockPolicyDigest = "bf7e9613b403740884ae03e4fa09991c66dd3ee5e8021984f27c99f36bd10f7b"

var fanoutBase = time.Unix(1_700_000_000, 0).UTC()

// countingTimeline records the causal timeline events each step asks for.
type countingTimeline struct {
	*memory.EndpointTimelineStore
	step    int
	fetched map[shared.ID]bool
}

func (c *countingTimeline) LoadTimelineEntries(ctx context.Context, assetID shared.ID, eventIDs []shared.ID) ([]endpoint.TimelineEntry, error) {
	c.step += len(eventIDs)
	for _, id := range eventIDs {
		c.fetched[id] = true
	}
	return c.EndpointTimelineStore.LoadTimelineEntries(ctx, assetID, eventIDs)
}

type recordingAudit struct{ entries []ports.AuditEntry }

func (r *recordingAudit) Record(_ context.Context, entry ports.AuditEntry) error {
	r.entries = append(r.entries, entry)
	return nil
}

// timelineSkipped sums what the correlation audit entries record as skipped timelines.
func (r *recordingAudit) timelineSkipped() int {
	total := 0
	for _, entry := range r.entries {
		n, _ := strconv.Atoi(entry.Metadata["timeline_skipped"])
		total += n
	}
	return total
}

// fanoutEngagement holds detections on one host each; detection i cites counts[i] causal timeline
// events that the endpoint timeline holds.
type fanoutEngagement struct {
	records    []detection.Record
	refs       map[shared.ID][]shared.ID
	provenance *memory.DetectionProvenanceStore
	timeline   *countingTimeline
	state      *memory.CorrelationStateStore
	incidents  *fakeIncidents
	audit      *recordingAudit
}

func newFanoutEngagement(t *testing.T, counts []int) *fanoutEngagement {
	t.Helper()
	ctx := testCtx()
	e := &fanoutEngagement{refs: map[shared.ID][]shared.ID{}, provenance: memory.NewDetectionProvenanceStore(),
		timeline: &countingTimeline{EndpointTimelineStore: memory.NewEndpointTimelineStore(), fetched: map[shared.ID]bool{}},
		state:    memory.NewCorrelationStateStore(), incidents: &fakeIncidents{}, audit: &recordingAudit{}}
	for i, count := range counts {
		id := fmt.Sprintf("d%03d", i+1)
		at := fanoutBase.Add(time.Duration(i) * time.Second)
		record := rec(id, fmt.Sprintf("host-%03d", i+1), at)
		record.AgentID, record.RecordedAt = "agent-1", at
		e.records = append(e.records, record)
		if count == 0 {
			continue
		}
		refs := make([]fleetagent.TelemetryReference, count)
		entries := make([]endpoint.TimelineEntry, count)
		for j := range refs {
			event := shared.ID(fmt.Sprintf("%s-ev%02d", id, j+1))
			refs[j] = fleetagent.TelemetryReference{StreamID: "stream-1", Epoch: 1, Sequence: uint64(i*1000 + j + 1), EventID: event, Digest: "digest"}
			entries[j] = endpoint.TimelineEntry{TenantID: "tenant-1", AssetID: record.AssetID, SourceAgentID: record.AgentID, EntityID: record.Detection.HostID, EventID: event, OccurredAt: at.Add(-time.Duration(j+1) * time.Millisecond), Kind: endpoint.TimelineProcessExit, Summary: "exit " + event.String()}
			e.refs[record.ID] = append(e.refs[record.ID], event)
		}
		transition := detectionprovenance.SealTransition(detectionprovenance.Transition{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: record.ID, Sequence: 1, Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending, AgentID: record.AgentID, AssetID: record.AssetID, OccurredAt: at, TelemetryRefs: refs}, "")
		current := detectionprovenance.Current{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: record.ID, Status: detectionprovenance.StatusPending, PendingInput: []byte("x"), UpdatedAt: at}
		if err := e.provenance.AdmitPending(ctx, current, transition); err != nil {
			t.Fatal(err)
		}
		if err := e.timeline.AppendTimeline(ctx, entries); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *fanoutEngagement) service(t *testing.T, cfg correlation.Config) *Service {
	t.Helper()
	return e.build(t, cfg, fakeDetections{recs: e.records}, e.provenance)
}

func (e *fanoutEngagement) build(t *testing.T, cfg correlation.Config, source ports.CorrelationDetectionSource, provenance ports.CorrelationProvenanceSource) *Service {
	t.Helper()
	svc, err := newTestService(source, provenance, e.timeline, e.state, e.incidents, nil, cfg, e.audit, func() time.Time { return fanoutBase.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// reversedProvenance returns Received transitions against the source order, as a store keyed by
// detection id may.
type reversedProvenance struct {
	*memory.DetectionProvenanceStore
}

func (r reversedProvenance) LoadReceivedTransitions(ctx context.Context, engagementID shared.ID, ids []shared.ID) ([]detectionprovenance.Transition, error) {
	transitions, err := r.DetectionProvenanceStore.LoadReceivedTransitions(ctx, engagementID, ids)
	sort.Slice(transitions, func(i, j int) bool { return transitions[i].DetectionID > transitions[j].DetectionID })
	return transitions, err
}

func (e *fanoutEngagement) totalRefs() int {
	total := 0
	for _, refs := range e.refs {
		total += len(refs)
	}
	return total
}

// fanoutRun is what the bounded steps did until the engagement was idle again.
type fanoutRun struct {
	parts      []shared.ID // the source cursor after each step that staged part of the snapshot
	maxFetched int         // most causal timeline events one step fetched
}

func (e *fanoutEngagement) correlateUntilIdle(t *testing.T, svc *Service) fanoutRun {
	t.Helper()
	ctx := testCtx()
	var run fanoutRun
	for range 2000 {
		before, err := e.state.LoadCorrelationState(ctx, "eng-1", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		e.timeline.step = 0
		result, err := svc.CorrelateEngagement(ctx, "operator", "eng-1")
		if err != nil {
			t.Fatalf("correlation step in phase %q at cursor %q: %v", before.Checkpoint.Phase, before.Checkpoint.SourceCursor.ID, err)
		}
		if before.Checkpoint.Phase == correlation.PhaseSource {
			after, err := e.state.LoadCorrelationState(ctx, "eng-1", nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			run.parts = append(run.parts, after.Checkpoint.SourceCursor.ID)
		}
		run.maxFetched = max(run.maxFetched, e.timeline.step)
		if result.Phase == "" && !result.HasMore {
			return run
		}
	}
	t.Fatal("correlation did not become idle")
	return run
}

// requireCorrelated checks that every detection reached an incident with its causal timeline, except
// the timelines of the named detections, which must not be attached.
func (e *fanoutEngagement) requireCorrelated(t *testing.T, withoutTimeline ...shared.ID) {
	t.Helper()
	detections, timeline := map[shared.ID]bool{}, map[shared.ID]bool{}
	for _, event := range e.incidents.events {
		switch event.Kind {
		case incident.EventCreated, incident.EventDetectionAttached:
			if !event.DetectionID.IsZero() {
				detections[event.DetectionID] = true
			}
		case incident.EventTimelineAttached:
			timeline[event.Timeline.EventID] = true
		}
	}
	skipped := map[shared.ID]bool{}
	for _, id := range withoutTimeline {
		skipped[id] = true
	}
	for _, record := range e.records {
		if !detections[record.ID] {
			t.Fatalf("detection %s reached no incident", record.ID)
		}
		for _, event := range e.refs[record.ID] {
			if timeline[event] == skipped[record.ID] {
				t.Fatalf("timeline event %s of detection %s attached=%v, want %v", event, record.ID, timeline[event], !skipped[record.ID])
			}
		}
	}
}

// The issue's page: 100 detections citing 1,291 causal timeline references, over the 500 one step may
// fetch. It is staged in ceil(1,291 / 500) = 3 parts instead of being refused on every step: 38
// detections of 13 references (494; a 39th would make 507), 38 more, and the last 24 (303). The parts
// follow the source order whatever order the provenance store returns.
func TestCorrelationStagesAPageOverTheReferenceLimitInParts(t *testing.T) {
	for _, order := range []string{"store order", "reverse source order"} {
		t.Run(order, func(t *testing.T) {
			counts := make([]int, 100)
			for i := range counts {
				counts[i] = 13
				if i >= 91 {
					counts[i] = 12
				}
			}
			e := newFanoutEngagement(t, counts)
			if total := e.totalRefs(); total != 1291 {
				t.Fatalf("fixture cites %d references, want 1,291", total)
			}
			var provenance ports.CorrelationProvenanceSource = e.provenance
			if order == "reverse source order" {
				provenance = reversedProvenance{e.provenance}
			}
			run := e.correlateUntilIdle(t, e.build(t, stockCorrelation(), fakeDetections{recs: e.records}, provenance))
			if !slices.Equal(run.parts, []shared.ID{"d038", "d076", "d100"}) || run.maxFetched != 494 {
				t.Fatalf("page staged in parts ending at %v fetching up to %d references, want d038, d076, d100 and 494", run.parts, run.maxFetched)
			}
			e.requireCorrelated(t)
			if n := e.audit.timelineSkipped(); n != 0 {
				t.Fatalf("audit records %d skipped timelines for detections within their limit", n)
			}
		})
	}
}

// Inside the limits nothing changes, and a part ends before the first detection that would pass the
// page limit.
func TestCorrelationSplitsAPageAtThePageReferenceLimit(t *testing.T) {
	cases := []struct {
		name        string
		detections  int
		sourceSteps int
	}{
		{name: "exactly at the limit", detections: 10, sourceSteps: 1},
		{name: "one detection over it", detections: 11, sourceSteps: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counts := make([]int, tc.detections)
			for i := range counts {
				counts[i] = 50
			}
			cfg := stockCorrelation()
			cfg.MaxTimelineRefsPerDetection, cfg.MaxTimelineRefsPerPage = 50, 500
			e := newFanoutEngagement(t, counts)
			run := e.correlateUntilIdle(t, e.service(t, cfg))
			if len(run.parts) != tc.sourceSteps || run.maxFetched != 500 {
				t.Fatalf("%d detections of 50 references: parts %v fetching up to %d, want %d steps of 500", tc.detections, run.parts, run.maxFetched, tc.sourceSteps)
			}
			e.requireCorrelated(t)
			if n := e.audit.timelineSkipped(); n != 0 {
				t.Fatalf("audit records %d skipped timelines for detections at their limit", n)
			}
		})
	}
}

// One detection citing more references than its own limit sits in the middle of a page, after one that
// cites none. It reaches an incident without its timeline, which is never fetched; the detections after
// it keep theirs, and the step records and logs the skip for it alone.
func TestCorrelationSkipsTheTimelineOfADetectionOverItsOwnLimit(t *testing.T) {
	e := newFanoutEngagement(t, []int{3, 0, 70, 3, 3})
	svc := e.service(t, stockCorrelation())
	var logs bytes.Buffer
	svc.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	e.correlateUntilIdle(t, svc)
	for _, event := range e.refs["d003"] {
		if e.timeline.fetched[event] {
			t.Fatalf("the timeline of the over-limit detection was fetched: %s", event)
		}
	}
	e.requireCorrelated(t, "d003")
	if n := e.audit.timelineSkipped(); n != 1 {
		t.Fatalf("audit records %d skipped timelines, want 1", n)
	}
	for _, want := range []string{"level=WARN", "correlation staged a detection without its causal timeline", "engagement=eng-1", "detection=d003", "reason=over_limit", "references=70", "limit=64"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log misses %q:\n%s", want, logs.String())
		}
	}
	if strings.Count(logs.String(), "without its causal timeline") != 1 {
		t.Fatalf("want one warning, for the over-limit detection only:\n%s", logs.String())
	}
}

// A stock agent sends one reference per evidence event, so its largest detection cites
// detection.MaxEvidence references. With the default page size and limits a full page of those is
// correlated with every timeline, in steps of at most 500 references.
func TestCorrelationDefaultsFitAPageOfTheLargestStockDetections(t *testing.T) {
	counts := make([]int, 100)
	for i := range counts {
		counts[i] = detection.MaxEvidence
	}
	e := newFanoutEngagement(t, counts)
	run := e.correlateUntilIdle(t, e.service(t, stockCorrelation()))
	if run.maxFetched > 500 {
		t.Fatalf("a step fetched %d references, over the default page limit of 500", run.maxFetched)
	}
	e.requireCorrelated(t)
	if n := e.audit.timelineSkipped(); n != 0 {
		t.Fatalf("audit records %d skipped timelines for stock detections", n)
	}
}

// An earlier release staged the first page of a snapshot and then stalled on the next page, which
// cites 1,291 references; 30 more detections arrived after the snapshot began. After the upgrade the
// snapshot continues from its cursor under the new per-detection default, the next snapshot (which
// reads the engagement from its first detection again) takes the later detections, and every detection
// gets its assignment.
func TestCorrelationResumesASnapshotAnEarlierReleaseLeftOnAnOverLimitPage(t *testing.T) {
	counts := make([]int, 230)
	for i := range counts {
		switch {
		case i < 100:
			counts[i] = 1
		case i < 191:
			counts[i] = 13
		case i < 200:
			counts[i] = 12
		default:
			counts[i] = 13
		}
	}
	e := newFanoutEngagement(t, counts)
	ctx := testCtx()
	earlier := stockCorrelation()
	earlier.MaxTimelineRefsPerDetection = 32
	previous := e.build(t, earlier, fakeDetections{recs: e.records[:200]}, e.provenance)
	for range 2 { // begin the snapshot over the first 200 detections, then stage its first page
		if _, err := previous.CorrelateEngagement(ctx, "operator", "eng-1"); err != nil {
			t.Fatal(err)
		}
	}
	stalled, err := e.state.LoadCorrelationState(ctx, "eng-1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cp := stalled.Checkpoint; cp.PolicyDigest != earlierStockPolicyDigest || cp.Phase != correlation.PhaseSource || cp.SourceCursor.ID != "d100" || cp.Snapshot.ID != "d200" {
		t.Fatalf("snapshot left by the earlier release = %+v", cp)
	}
	upgraded := e.service(t, stockCorrelation())
	run := e.correlateUntilIdle(t, upgraded)
	if len(run.parts) < 4 || !slices.Equal(run.parts[:3], []shared.ID{"d138", "d176", "d200"}) {
		t.Fatalf("resumed snapshot staged parts ending at %v, want the 3 parts of the stalled page first: d138, d176, d200", run.parts)
	}
	if run.maxFetched > 500 || run.parts[len(run.parts)-1] != "d230" {
		t.Fatalf("next snapshot staged parts ending at %v fetching up to %d references, want it to reach d230 within 500 per step", run.parts, run.maxFetched)
	}
	e.requireCorrelated(t)
}

// The upgrade rule covers the former per-detection default only: a snapshot begun under another window
// is still refused, as before.
func TestCorrelationStillRefusesASnapshotBegunUnderAnotherPolicy(t *testing.T) {
	e := newFanoutEngagement(t, []int{1, 1})
	ctx := testCtx()
	other := stockCorrelation()
	other.Window, other.MaxTimelineRefsPerDetection = time.Hour, 32
	if _, err := e.service(t, other).CorrelateEngagement(ctx, "operator", "eng-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.service(t, stockCorrelation()).CorrelateEngagement(ctx, "operator", "eng-1"); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("snapshot begun under another window: err=%v, want a policy conflict", err)
	}
}
