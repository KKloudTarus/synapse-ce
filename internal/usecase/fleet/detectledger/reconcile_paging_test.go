package detectledger

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type pageRead struct {
	after      ports.PendingCursor
	limit, got int
}

// pagingSpy records every ListPending read, fails the failOn-th one when set, and refuses to go on past
// twenty so a pass that never advances its cursor ends the test instead of looping.
type pagingSpy struct {
	ports.DetectionProvenanceStore
	failOn int
	reads  []pageRead
}

var errSpyList = errors.New("the pending list is unavailable")

func (s *pagingSpy) ListPending(ctx context.Context, after ports.PendingCursor, limit int) ([]detectionprovenance.Current, error) {
	n := len(s.reads) + 1
	if n > 20 {
		return nil, errors.New("runaway paging: more than twenty page reads")
	}
	if n == s.failOn {
		s.reads = append(s.reads, pageRead{after: after, limit: limit, got: -1})
		return nil, errSpyList
	}
	page, err := s.DetectionProvenanceStore.ListPending(ctx, after, limit)
	s.reads = append(s.reads, pageRead{after: after, limit: limit, got: len(page)})
	return page, err
}

func (f pendingFixture) spy(failOn int) *pagingSpy {
	spy := &pagingSpy{DetectionProvenanceStore: f.provenance, failOn: failOn}
	f.svc.provenance = spy
	return spy
}

func (s *pagingSpy) sizes() []int {
	out := make([]int, len(s.reads))
	for i, read := range s.reads {
		out[i] = read.got
	}
	return out
}

// A backlog larger than a page is read a page at a time, each read starting after the last row of the one
// before, and every detection is still reconciled once. Detections completed while the pass runs do not
// shift the pages that follow.
func TestReconcilePendingDetectionsReadsThePendingBacklogInPages(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}, "eng-2": {"d-d", "d-e"}})
	f.svc.pendingPage = 2
	spy := f.spy(0)
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-c": errTelemetryStore})

	completed, err := f.svc.ReconcilePendingDetections(tctx())
	if !errors.Is(err, errTelemetryStore) || completed != 4 {
		t.Fatalf("completed = %d, err = %v; want 4 and d-c's failure", completed, err)
	}
	wantCursors := []ports.PendingCursor{{}, {EngagementID: "eng-1", DetectionID: "d-b"}, {EngagementID: "eng-2", DetectionID: "d-d"}}
	if len(spy.reads) != 3 {
		t.Fatalf("reads = %+v, want 3", spy.reads)
	}
	for i, read := range spy.reads {
		if read.limit != 2 || read.after != wantCursors[i] {
			t.Errorf("read %d = %+v, want limit 2 after %+v", i, read, wantCursors[i])
		}
	}
	if got := spy.sizes(); !slices.Equal(got, []int{2, 2, 1}) {
		t.Fatalf("page sizes = %v, want [2 2 1]", got)
	}
	for _, d := range []struct {
		engagement, detection shared.ID
		want                  detectionprovenance.Status
	}{
		{"eng-1", "d-a", detectionprovenance.StatusComplete}, {"eng-1", "d-b", detectionprovenance.StatusComplete},
		{"eng-1", "d-c", detectionprovenance.StatusPending}, {"eng-2", "d-d", detectionprovenance.StatusComplete},
		{"eng-2", "d-e", detectionprovenance.StatusComplete},
	} {
		if got := f.status(t, d.engagement, d.detection); got != d.want {
			t.Errorf("%s/%s = %s, want %s", d.engagement, d.detection, got, d.want)
		}
	}
}

// A page that is full is followed by one more read, since only a short page ends the pass; a backlog
// shorter than a page takes one read.
func TestReconcilePendingDetectionsStopsAtTheFirstShortPage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		batch map[shared.ID][]shared.ID
		want  []int
	}{
		{"nothing pending", map[shared.ID][]shared.ID{}, []int{0}},
		{"one detection", map[shared.ID][]shared.ID{"eng-1": {"d-a"}}, []int{1}},
		{"exactly one page", map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}}, []int{2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t, tc.batch)
			f.svc.pendingPage = 2
			spy := f.spy(0)
			f.telemetry.set(ports.TelemetryReferencesDurable, nil)
			if _, err := f.svc.ReconcilePendingDetections(tctx()); err != nil {
				t.Fatal(err)
			}
			if got := spy.sizes(); !slices.Equal(got, tc.want) {
				t.Fatalf("page sizes = %v, want %v", got, tc.want)
			}
		})
	}
}

// When a later page cannot be read, what the earlier pages completed stays completed and is correlated, and
// the pass reports that it could not finish.
func TestReconcilePendingDetectionsKeepsWhatItCompletedWhenALaterPageCannotBeRead(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}, "eng-2": {"d-d", "d-e"}})
	f.svc.pendingPage = 2
	spy := f.spy(2)
	var mu sync.Mutex
	correlated := map[shared.ID]bool{}
	f.svc.SetCorrelator(func(_ context.Context, _ string, engagementID shared.ID) (CorrelationProgress, error) {
		mu.Lock()
		defer mu.Unlock()
		correlated[engagementID] = true
		return CorrelationProgress{}, nil
	})
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)

	completed, err := f.svc.ReconcilePendingDetections(tctx())
	f.svc.WaitCorrelation()
	if !errors.Is(err, errSpyList) || !strings.Contains(err.Error(), "list pending detection provenance") || completed != 2 {
		t.Fatalf("completed = %d, err = %v; want 2 and the page read's failure", completed, err)
	}
	if len(spy.reads) != 2 {
		t.Fatalf("reads = %+v, want the pass to stop at the failed one", spy.reads)
	}
	mu.Lock()
	defer mu.Unlock()
	if !correlated["eng-1"] || correlated["eng-2"] {
		t.Fatalf("correlated = %v, want only eng-1, which page one completed", correlated)
	}
	if got := f.status(t, "eng-1", "d-c"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-c = %s, want pending: its page was never read", got)
	}
}

func TestReconcilePendingDetectionsReportsAFirstPageFailure(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	f.svc.pendingPage = 2
	f.spy(1)
	completed, err := f.svc.ReconcilePendingDetections(tctx())
	if !errors.Is(err, errSpyList) || completed != 0 {
		t.Fatalf("completed = %d, err = %v; want 0 and the read's failure", completed, err)
	}
}

// Two slow rows together need more time than a tenant visit. Other rows are ready.
type timedTelemetry struct {
	slow    map[shared.ID]ports.TelemetryReferenceStatus
	blocked shared.ID
	seen    []shared.ID
}

func (r *timedTelemetry) ResolveTelemetryReferences(ctx context.Context, _, _ shared.ID, _ string, refs []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	id := refs[0].EventID
	r.seen = append(r.seen, id)
	if id == r.blocked {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if status, ok := r.slow[id]; ok {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(35 * time.Second):
			return status, nil
		}
	}
	return ports.TelemetryReferencesDurable, nil
}

func TestPeriodicRepairResumesAfterInterruptedDetectionAndWraps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"a", "b", "c", "d", "e"}, "eng-2": {"f"}, "eng-3": {"g"}})
		f.svc.pendingPage = 2
		resolver := &timedTelemetry{slow: map[shared.ID]ports.TelemetryReferenceStatus{
			"event-b": ports.TelemetryReferencesMissing, "event-c": ports.TelemetryReferencesMissing,
			"event-d": ports.TelemetryReferencesMissing, "event-e": ports.TelemetryReferencesMissing,
		}}
		f.svc.telemetry = resolver
		correlations, _ := recordCorrelations(f.svc)
		periodic := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"t1"}}, f.svc)
		visit := func() {
			t.Helper()
			resolver.seen = nil
			if err := periodic.RunOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		visit()
		if !slices.Equal(resolver.seen, []shared.ID{"event-a", "event-b", "event-c"}) ||
			f.status(t, "eng-1", "a") != detectionprovenance.StatusComplete || correlations()["eng-1"] != "system:detection-reconcile" {
			t.Fatalf("interrupted visit attempted %v; want the completed first row correlated", resolver.seen)
		}
		visit()
		if !slices.Equal(resolver.seen, []shared.ID{"event-c", "event-d"}) {
			t.Fatalf("second visit attempted %v; want a fresh attempt for c before d", resolver.seen)
		}
		visit()
		if !slices.Equal(resolver.seen, []shared.ID{"event-d", "event-e"}) {
			t.Fatalf("third visit attempted %v; want a fresh attempt for d before e", resolver.seen)
		}
		visit()
		if !slices.Equal(resolver.seen, []shared.ID{"event-e", "event-f", "event-g"}) ||
			f.status(t, "eng-3", "g") != detectionprovenance.StatusComplete || correlations()["eng-3"] != "system:detection-reconcile" {
			t.Fatalf("fourth visit attempted %v; want the two ready rows after the slow prefix", resolver.seen)
		}
		clear(resolver.slow)
		visit()
		if !slices.Equal(resolver.seen, []shared.ID{"event-b", "event-c", "event-d", "event-e"}) ||
			f.status(t, "eng-1", "b") != detectionprovenance.StatusComplete || f.status(t, "eng-1", "c") != detectionprovenance.StatusComplete {
			t.Fatalf("wrapped visit attempted %v; want both earlier pending detections", resolver.seen)
		}
	})
}

func TestResumePendingDetectionsRetriesAFailedPageWithoutSkippingRows(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"a", "b"}, "eng-2": {"a", "b"}})
	f.svc.pendingPage = 2
	spy := f.spy(2)
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)

	want := ports.PendingCursor{EngagementID: "eng-1", DetectionID: "b"}
	n, next, err := f.svc.ResumePendingDetections(tctx(), ports.PendingCursor{})
	if n != 2 || next != want || !errors.Is(err, errSpyList) {
		t.Fatalf("failed second page = %d completed, next %+v, %v; want 2 and the last attempted row", n, next, err)
	}
	spy.failOn = 3
	n, next, err = f.svc.ResumePendingDetections(tctx(), next)
	if n != 0 || next != want || !errors.Is(err, errSpyList) {
		t.Fatalf("failed page retry = %d completed, next %+v, %v; want the same cursor", n, next, err)
	}
	n, next, err = f.svc.ResumePendingDetections(tctx(), next)
	if n != 2 || next != (ports.PendingCursor{}) || err != nil || f.status(t, "eng-2", "a") != detectionprovenance.StatusComplete {
		t.Fatalf("recovered page = %d completed, next %+v, %v; want both rows complete and a wrapped cursor", n, next, err)
	}
}

func TestResumePendingDetectionsWrapsAnEmptyTailAtAnExactPageBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng": {"a", "b"}})
		f.svc.pendingPage = 2
		slow := &timedTelemetry{slow: map[shared.ID]ports.TelemetryReferenceStatus{
			"event-a": ports.TelemetryReferencesMissing, "event-b": ports.TelemetryReferencesMissing,
		}}
		f.svc.telemetry = slow
		ctx, cancel := context.WithTimeout(tctx(), time.Minute)
		defer cancel()
		n, next, err := f.svc.ResumePendingDetections(ctx, ports.PendingCursor{})
		if n != 0 || !errors.Is(err, context.DeadlineExceeded) || next != (ports.PendingCursor{EngagementID: "eng", DetectionID: "a"}) {
			t.Fatalf("visit interrupted at b = %d completed, next %+v, %v; want a fresh visit for b", n, next, err)
		}
		slow.blocked = "event-b"
		ctx, cancelFresh := context.WithTimeout(tctx(), time.Minute)
		defer cancelFresh()
		n, next, err = f.svc.ResumePendingDetections(ctx, next)
		if n != 0 || !errors.Is(err, context.DeadlineExceeded) || next != (ports.PendingCursor{EngagementID: "eng", DetectionID: "b"}) {
			t.Fatalf("b stalled throughout its fresh visit = %d completed, next %+v, %v; want to advance past b", n, next, err)
		}
		slow.blocked = ""
		clear(slow.slow)
		n, next, err = f.svc.ResumePendingDetections(tctx(), next)
		if n != 2 || next != (ports.PendingCursor{}) || err != nil {
			t.Fatalf("visit starting past the last row = %d completed, next %+v, %v; want both earlier rows retried", n, next, err)
		}
	})
}

func TestPeriodicRepairGivesAnInterruptedReadyRowAFreshVisit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"a"}, "eng-2": {"b"}, "eng-3": {"c"}})
		f.svc.pendingPage = 1
		resolver := &timedTelemetry{slow: map[shared.ID]ports.TelemetryReferenceStatus{
			"event-a": ports.TelemetryReferencesMissing, "event-b": ports.TelemetryReferencesDurable,
		}}
		f.svc.telemetry = resolver
		correlations, _ := recordCorrelations(f.svc)
		runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"t1"}}, f.svc)
		if err := runner.RunOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(resolver.seen, []shared.ID{"event-a", "event-b"}) || f.status(t, "eng-2", "b") != detectionprovenance.StatusPending {
			t.Fatalf("first visit attempted %v; want B interrupted after A used 35 seconds", resolver.seen)
		}
		resolver.seen = nil
		if err := runner.RunOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(resolver.seen, []shared.ID{"event-b", "event-c"}) || f.status(t, "eng-2", "b") != detectionprovenance.StatusComplete ||
			f.status(t, "eng-3", "c") != detectionprovenance.StatusComplete || correlations()["eng-2"] != "system:detection-reconcile" {
			t.Fatalf("second visit attempted %v; want B to get its 35 seconds, complete and correlate before C", resolver.seen)
		}
	})
}

func TestPeriodicRepairAdvancesPastAStuckFirstRow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng": {"a", "b", "c"}})
		resolver := &timedTelemetry{blocked: "event-a"}
		f.svc.telemetry = resolver
		runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"t1"}}, f.svc)
		for range 2 {
			if err := runner.RunOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(resolver.seen, []shared.ID{"event-a", "event-b", "event-c"}) ||
			f.status(t, "eng", "a") != detectionprovenance.StatusPending || f.status(t, "eng", "b") != detectionprovenance.StatusComplete ||
			f.status(t, "eng", "c") != detectionprovenance.StatusComplete {
			t.Fatalf("two visits with A permanently blocked attempted %v; want B and C complete", resolver.seen)
		}
		resolver.blocked = ""
		if err := runner.RunOnce(t.Context()); err != nil || f.status(t, "eng", "a") != detectionprovenance.StatusComplete {
			t.Fatalf("wrap after A recovered = %v; want A complete", err)
		}
	})
}
