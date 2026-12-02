package detectledger

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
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

func withPendingPageSize(t *testing.T, n int) {
	t.Helper()
	original := pendingPageSize
	pendingPageSize = n
	t.Cleanup(func() { pendingPageSize = original })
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
	withPendingPageSize(t, 2)
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}, "eng-2": {"d-d", "d-e"}})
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
	withPendingPageSize(t, 2)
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
	withPendingPageSize(t, 2)
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}, "eng-2": {"d-d", "d-e"}})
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
	withPendingPageSize(t, 2)
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	f.spy(1)
	completed, err := f.svc.ReconcilePendingDetections(tctx())
	if !errors.Is(err, errSpyList) || completed != 0 {
		t.Fatalf("completed = %d, err = %v; want 0 and the read's failure", completed, err)
	}
}
