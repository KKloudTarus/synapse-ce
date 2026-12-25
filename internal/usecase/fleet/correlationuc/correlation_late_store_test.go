package correlationuc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

var lateBase = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// lateStore is one engagement in the in-memory stores that every API replica shares.
type lateStore struct {
	records    *memory.DetectionRecordStore
	provenance *memory.DetectionProvenanceStore
	timeline   *memory.EndpointTimelineStore
	state      *memory.CorrelationStateStore
	incidents  *fakeIncidents
}

func newLateStore() *lateStore {
	return &lateStore{records: memory.NewDetectionRecordStore(), provenance: memory.NewDetectionProvenanceStore(),
		timeline: memory.NewEndpointTimelineStore(), state: memory.NewCorrelationStateStore(), incidents: &fakeIncidents{}}
}

// replica is the correlator of one API process whose clock runs offset from the others.
func (s *lateStore) replica(t *testing.T, offset time.Duration, pageSize int) *Service {
	t.Helper()
	svc, err := NewService(s.records, s.provenance, s.timeline, s.state, memory.NewCorrelationLateProbe(s.records, s.state), s.incidents, nil,
		correlation.Config{Window: time.Hour, AllowedLateness: 5 * time.Minute, MaxPerIncident: 50, PageSize: pageSize},
		&fakeAudit{}, func() time.Time { return lateBase.Add(time.Hour + offset) })
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// store saves a detection on host-1 whose receipt time, its recorded_at, is receivedAt.
func (s *lateStore) store(t *testing.T, id string, receivedAt time.Time) {
	t.Helper()
	s.storeObserved(t, id, receivedAt, receivedAt.Add(-time.Second))
}

// storeObserved saves a detection on host-1 observed at observed and received at receivedAt.
func (s *lateStore) storeObserved(t *testing.T, id string, receivedAt, observed time.Time) {
	t.Helper()
	rule, ok := detection.Lookup("det.process_enumeration")
	if !ok {
		t.Fatal("missing detection rule fixture")
	}
	detected, err := detection.NewDetection(rule, "host-1", "agent-1", []detection.Event{{Class: detection.ClassProcess, At: observed, Host: "host-1",
		Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}}, observed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.records.AppendDetection(testCtx(), detection.Record{ID: shared.ID(id), TenantID: "tenant-1", EngagementID: "eng-1", AssetID: "asset-1",
		AgentID: "agent-1", Detection: detected, EvidenceID: shared.ID("ev-" + id), BatchSeq: 1, RecordedAt: receivedAt}); err != nil {
		t.Fatal(err)
	}
}

// run takes steps as the run after a detection batch does, until a step reports no work, and returns how
// many it took.
func (s *lateStore) run(t *testing.T, svc *Service) int {
	t.Helper()
	for step := 1; step <= 64; step++ {
		result, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
		if err != nil {
			t.Fatalf("step %d: %v", step, err)
		}
		if result.Phase == "" && !result.HasMore {
			return step
		}
	}
	t.Fatal("correlation run did not finish in 64 steps")
	return 0
}

func (s *lateStore) revision(t *testing.T) uint64 {
	t.Helper()
	state, err := s.state.LoadCorrelationState(testCtx(), "eng-1", nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	return state.Checkpoint.Revision
}

// assignedOnce checks that each detection has its assignment and one incident event that names it, and that
// no other detection has one.
func (s *lateStore) assignedOnce(t *testing.T, ids ...shared.ID) {
	t.Helper()
	state, err := s.state.LoadCorrelationState(testCtx(), "eng-1", ids, 100)
	if err != nil {
		t.Fatal(err)
	}
	named := map[shared.ID]int{}
	for _, event := range s.incidents.events {
		if event.DetectionID != "" {
			named[event.DetectionID]++
		}
	}
	for _, id := range ids {
		if _, ok := state.KnownSignalIDs[id]; !ok || named[id] != 1 {
			t.Errorf("detection %s: assigned %v, named by %d incident events; want assigned and one event", id, ok, named[id])
		}
	}
	if len(named) != len(ids) {
		t.Errorf("incident events name %v, want only %v", named, ids)
	}
}

// The sequence of the issue: b is stored and correlated, then a, received one second before b, is stored.
// The run after a assigns it without waiting for a newer detection, in as many steps as any snapshot, and
// c is assigned after it as before.
func TestADetectionStoredAfterANewerOneIsAssignedWithoutAnother(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	s.store(t, "b", lateBase.Add(time.Second))
	if steps := s.run(t, svc); steps != 3 || len(s.incidents.events) != 1 {
		t.Fatalf("b: %d steps, %d incident events; want 3 and 1", steps, len(s.incidents.events))
	}
	s.store(t, "a", lateBase)
	if steps := s.run(t, svc); steps != 3 || len(s.incidents.events) != 2 {
		t.Fatalf("a: %d steps, %d incident events; want 3 and 2", steps, len(s.incidents.events))
	}
	s.store(t, "c", lateBase.Add(2*time.Second))
	if steps := s.run(t, svc); steps != 3 || len(s.incidents.events) != 3 {
		t.Fatalf("c: %d steps, %d incident events; want 3 and 3", steps, len(s.incidents.events))
	}
	s.assignedOnce(t, "a", "b", "c")

	// Caught up and quiet: a step begins no snapshot, although a, b and c are inside the lookback.
	before := s.revision(t)
	for range 3 {
		result, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
		if err != nil || result.Phase != "" || result.HasMore {
			t.Fatalf("idle step = %+v, %v; want no phase and no work", result, err)
		}
	}
	if after := s.revision(t); after != before {
		t.Fatalf("idle steps moved the checkpoint from revision %d to %d", before, after)
	}
}

// Three API replicas correlate one engagement. Their receipt times differ from the order in which the rows
// are stored by up to LateStoreWindow, because their clocks differ. A detection that a slower replica
// received just before b is stored after b was correlated, and the run on that replica assigns it.
func TestReplicaClocksWithinTheLookbackLoseNoDetection(t *testing.T) {
	s := newLateStore()
	fast, slow, slowest := s.replica(t, 0, 0), s.replica(t, -1500*time.Millisecond, 0), s.replica(t, -correlation.LateStoreWindow, 0)
	b := lateBase.Add(time.Minute)
	s.store(t, "b", b)
	s.run(t, fast)
	s.store(t, "a1", b.Add(-1500*time.Millisecond-100*time.Millisecond))
	if steps := s.run(t, slow); steps != 3 {
		t.Fatalf("a1 took %d steps, want 3", steps)
	}
	s.store(t, "a2", b.Add(-correlation.LateStoreWindow)) // exactly at the edge of the lookback
	if steps := s.run(t, slowest); steps != 3 {
		t.Fatalf("a2 took %d steps, want 3", steps)
	}
	s.assignedOnce(t, "a1", "a2", "b")
	before := s.revision(t)
	for _, replica := range []*Service{fast, slow, slowest} {
		if steps := s.run(t, replica); steps != 1 {
			t.Fatalf("a caught-up replica took %d steps, want 1 that does nothing", steps)
		}
	}
	if after := s.revision(t); after != before {
		t.Fatalf("caught-up replicas moved the checkpoint from revision %d to %d", before, after)
	}
}

// A detection received more than LateStoreWindow before the newest correlated one is beyond the lookback.
// It waits until a newer detection starts a snapshot, as the guide says.
func TestADetectionBeyondTheLookbackWaitsForANewerOne(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	b := lateBase.Add(time.Minute)
	s.store(t, "b", b)
	s.run(t, svc)
	s.store(t, "z", b.Add(-correlation.LateStoreWindow-time.Microsecond))
	if steps := s.run(t, svc); steps != 1 || len(s.incidents.events) != 1 {
		t.Fatalf("z: %d steps, %d incident events; want 1 and 1", steps, len(s.incidents.events))
	}
	s.store(t, "c", b.Add(time.Second))
	s.run(t, svc)
	s.assignedOnce(t, "b", "c", "z")
}

// A detection stored while a snapshot is open, after the snapshot has read past its receipt time, makes the
// step that completes the snapshot report more work. The run goes on and assigns it, and the detections the
// snapshot already assigned keep their one assignment.
func TestCompletingStepReportsADetectionStoredBehindTheSnapshot(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 1)
	s.store(t, "d1", lateBase)
	s.store(t, "d2", lateBase.Add(time.Second))
	step := func() Result {
		t.Helper()
		result, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	step() // begins the snapshot at d2
	step() // stages d1
	s.store(t, "a", lateBase.Add(-500*time.Millisecond))
	step() // stages d2
	step() // consumes d1
	if got := step(); got.Phase != "" || !got.HasMore {
		t.Fatalf("completing step = %+v, want no phase and more work for a", got)
	}
	s.run(t, svc)
	s.assignedOnce(t, "a", "d1", "d2")
}

// The lookback reads every page of the window: with one detection per page, a late detection behind two
// assigned ones is still found.
func TestTheLookbackReadsEveryPageOfTheWindow(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 1)
	b := lateBase.Add(time.Minute)
	s.store(t, "x", b.Add(-6*time.Second))
	s.store(t, "y", b.Add(-4*time.Second))
	s.store(t, "b", b)
	s.run(t, svc)
	s.store(t, "a", b.Add(-time.Second))
	s.run(t, svc)
	s.assignedOnce(t, "a", "b", "x", "y")
}

// Detections of one batch share their receipt time. A detection stored late with the receipt time of the
// completed position and a lower id is assigned.
func TestALateDetectionAtTheSameInstantIsAssigned(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	s.store(t, "d-2", lateBase)
	s.run(t, svc)
	s.store(t, "d-1", lateBase)
	if steps := s.run(t, svc); steps != 3 {
		t.Fatalf("d-1 took %d steps, want 3", steps)
	}
	s.assignedOnce(t, "d-1", "d-2")
}

// An unassigned detection inside the lookback that has expired is not correlated, so it starts no snapshot.
func TestAnExpiredDetectionInTheLookbackStartsNoSnapshot(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0) // its clock is lateBase plus an hour
	s.store(t, "b", lateBase)
	s.run(t, svc)
	rule, _ := detection.Lookup("det.process_enumeration")
	detected, err := detection.NewDetection(rule, "host-1", "agent-1", []detection.Event{{Class: detection.ClassProcess, At: lateBase, Host: "host-1",
		Process: &detection.ProcessEvent{PID: 1, Comm: "ps", Path: "/usr/bin/ps"}}}, lateBase)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.records.AppendDetection(testCtx(), detection.Record{ID: "a", TenantID: "tenant-1", EngagementID: "eng-1", AssetID: "asset-1", AgentID: "agent-1",
		Detection: detected, EvidenceID: "ev-a", BatchSeq: 1, RecordedAt: lateBase.Add(-time.Second), ExpiresAt: lateBase.Add(30 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	before := s.revision(t)
	if steps := s.run(t, svc); steps != 1 || s.revision(t) != before {
		t.Fatalf("expired detection: %d steps, revision %d to %d; want 1 step that changes nothing", steps, before, s.revision(t))
	}
	s.assignedOnce(t, "b")
}

// repeatingSource answers every page from the first detection on, whatever the cursor says.
type repeatingSource struct{ *memory.DetectionRecordStore }

func (r repeatingSource) ListCorrelationSourcePage(ctx context.Context, engagementID shared.ID, _, through correlation.SourcePosition, asOf time.Time, limit int) ([]detection.Record, bool, error) {
	return r.DetectionRecordStore.ListCorrelationSourcePage(ctx, engagementID, correlation.SourcePosition{}, through, asOf, limit)
}

// A store whose lookback page does not move past the cursor fails the step instead of reading forever.
func TestALookbackPageThatDoesNotAdvanceFailsTheStep(t *testing.T) {
	s := newLateStore()
	s.store(t, "x", lateBase)
	s.store(t, "b", lateBase.Add(time.Second))
	s.run(t, s.replica(t, 0, 0))
	svc, err := newTestService(repeatingSource{s.records}, s.provenance, s.timeline, s.state, s.incidents, nil,
		correlation.Config{Window: time.Hour, MaxPerIncident: 50, PageSize: 1}, &fakeAudit{}, func() time.Time { return lateBase.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "invalid correlation source page order") {
			t.Fatalf("err = %v, want the page order conflict", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the step did not end in 10s")
	}
}

// A late detection observed before the watermark is isolated once with the lateness note, like any detection
// that arrives behind it, and the run after it ends.
func TestALateDetectionBehindTheWatermarkIsIsolatedOnce(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	s.store(t, "b", lateBase.Add(time.Second))
	s.run(t, svc)
	s.storeObserved(t, "a", lateBase, lateBase.Add(-10*time.Minute)) // the watermark is 5 minutes before b
	if steps := s.run(t, svc); steps != 3 {
		t.Fatalf("a took %d steps, want 3", steps)
	}
	notes := 0
	for _, event := range s.incidents.events {
		if event.Kind == incident.EventAnalystCommented && strings.Contains(event.Comment, "detection a at") && strings.Contains(event.Comment, "arrived behind watermark") {
			notes++
		}
	}
	if notes != 1 {
		t.Fatalf("%d lateness notes for a, want 1: %+v", notes, s.incidents.events)
	}
	s.assignedOnce(t, "a", "b")
	if steps := s.run(t, svc); steps != 1 {
		t.Fatalf("after a: %d steps, want 1 that does nothing", steps)
	}
}

type commitHookState struct {
	*memory.CorrelationStateStore
	afterCommit func()
}

func (s *commitHookState) CommitCorrelationConsume(ctx context.Context, engagementID shared.ID, expected uint64, next correlation.Checkpoint, added []correlation.Assignment, active []correlation.ActiveSession, snapshot correlation.SourcePosition, complete bool) error {
	err := s.CorrelationStateStore.CommitCorrelationConsume(ctx, engagementID, expected, next, added, active, snapshot, complete)
	if err == nil && complete && s.afterCommit != nil {
		hook := s.afterCommit
		s.afterCommit = nil
		hook()
	}
	return err
}

type failNextPageSource struct {
	*memory.DetectionRecordStore
	fail bool
}

func (s *failNextPageSource) ListCorrelationSourcePage(ctx context.Context, engagementID shared.ID, after, through correlation.SourcePosition, asOf time.Time, limit int) ([]detection.Record, bool, error) {
	if s.fail {
		s.fail = false
		return nil, false, errors.New("temporary source failure")
	}
	return s.DetectionRecordStore.ListCorrelationSourcePage(ctx, engagementID, after, through, asOf, limit)
}

func TestDetectionStoredDuringFinalCommitIsReported(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	s.store(t, "b", lateBase.Add(time.Second))
	svc.state = &commitHookState{CorrelationStateStore: s.state, afterCommit: func() {
		s.store(t, "a", lateBase)
	}}
	for step := 0; step < 2; step++ {
		if _, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1"); err != nil {
			t.Fatal(err)
		}
	}
	result, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
	if err != nil || result.Phase != "" || !result.HasMore {
		t.Fatalf("final step = %+v, %v; want more work", result, err)
	}
	s.run(t, svc)
	s.assignedOnce(t, "a", "b")
}

func TestFailedPostCommitLookbackPreservesResultAndRetries(t *testing.T) {
	s := newLateStore()
	svc := s.replica(t, 0, 0)
	audit := &fakeAudit{}
	svc.audit = audit
	source := &failNextPageSource{DetectionRecordStore: s.records}
	svc.source = source
	svc.lateProbe = testLateProbe{source: source, state: s.state, pageSize: svc.cfg.PageSize, activeLimit: svc.cfg.MaxActiveSessions}
	svc.state = &commitHookState{CorrelationStateStore: s.state, afterCommit: func() {
		s.store(t, "a", lateBase)
		source.fail = true
	}}
	s.store(t, "b", lateBase.Add(time.Second))
	for step := 0; step < 2; step++ {
		if _, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1"); err != nil {
			t.Fatal(err)
		}
	}
	result, err := svc.CorrelateEngagement(testCtx(), "agent-1", "eng-1")
	if err != nil || !result.HasMore || len(result.Created) != 1 || audit.n != 3 {
		t.Fatalf("final step = %+v, %v; audits = %d; want committed result and retry", result, err, audit.n)
	}
	s.run(t, svc)
	s.assignedOnce(t, "a", "b")
}
