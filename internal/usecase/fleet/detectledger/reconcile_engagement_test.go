package detectledger

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type engagementPageRead struct {
	engagement, after shared.ID
	limit, got        int
}

// engagementPagingSpy records every ListEngagementPending read and fails the failOn-th one when set. A
// whole-engagement ListCurrent fails the test: a v2 batch must not read the engagement's history (#1822).
type engagementPagingSpy struct {
	ports.DetectionProvenanceStore
	t      *testing.T
	failOn int
	reads  []engagementPageRead
}

func (s *engagementPagingSpy) ListEngagementPending(ctx context.Context, engagementID, after shared.ID, limit int) ([]detectionprovenance.Current, error) {
	n := len(s.reads) + 1
	if n > 20 {
		return nil, errors.New("runaway paging: more than twenty page reads")
	}
	if n == s.failOn {
		s.reads = append(s.reads, engagementPageRead{engagement: engagementID, after: after, limit: limit, got: -1})
		return nil, errSpyList
	}
	page, err := s.DetectionProvenanceStore.ListEngagementPending(ctx, engagementID, after, limit)
	s.reads = append(s.reads, engagementPageRead{engagement: engagementID, after: after, limit: limit, got: len(page)})
	return page, err
}

func (s *engagementPagingSpy) ListCurrent(context.Context, shared.ID) ([]detectionprovenance.Current, error) {
	s.t.Error("ListCurrent read every provenance row of the engagement")
	return nil, errors.New("ListCurrent is not expected here")
}

func (f pendingFixture) engagementSpy(t *testing.T, failOn int) *engagementPagingSpy {
	spy := &engagementPagingSpy{DetectionProvenanceStore: f.provenance, t: t, failOn: failOn}
	f.svc.provenance = spy
	return spy
}

func (s *engagementPagingSpy) cursors() []shared.ID {
	out := make([]shared.ID, len(s.reads))
	for i, read := range s.reads {
		out[i] = read.after
	}
	return out
}

func (s *engagementPagingSpy) sizes() []int {
	out := make([]int, len(s.reads))
	for i, read := range s.reads {
		out[i] = read.got
	}
	return out
}

// Delivery and redelivery read only the signed detection IDs, even when other pending work is ready.
func TestIngestV2DoesNotListTheEngagementBacklog(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}, "eng-2": {"d-c"}})
	f.svc.pendingPage = 2
	spy := f.engagementSpy(t, 0)
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)

	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 3, "d-d")
	result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.SealedRecords, []shared.ID{"d-d"}) {
		t.Fatalf("sealed = %v, want d-d", result.SealedRecords)
	}
	if replay, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items); err != nil || !slices.Equal(replay.Skipped, []shared.ID{"d-d"}) {
		t.Fatalf("redelivery = %+v, err = %v", replay, err)
	}
	if len(spy.reads) != 0 {
		t.Fatalf("ingest paged unrelated detections: %+v", spy.reads)
	}
	for _, d := range []struct {
		engagement, detection shared.ID
		want                  detectionprovenance.Status
	}{
		{"eng-1", "d-a", detectionprovenance.StatusPending}, {"eng-1", "d-b", detectionprovenance.StatusPending},
		{"eng-1", "d-d", detectionprovenance.StatusComplete}, {"eng-2", "d-c", detectionprovenance.StatusPending},
	} {
		if got := f.status(t, d.engagement, d.detection); got != d.want {
			t.Errorf("%s/%s = %s, want %s", d.engagement, d.detection, got, d.want)
		}
	}
}

// The engagement pass keeps the #1789 behaviour across pages: a failing detection does not stop the
// detections after it, on its page or on the next one, and its failure is returned after them.
func TestReconcilePendingPagesPastAFailingDetection(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c", "d-d", "d-e"}})
	f.svc.pendingPage = 2
	spy := f.engagementSpy(t, 0)
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-b": errTelemetryStore})

	completed, err := f.svc.ReconcilePending(tctx(), "eng-1")
	if !errors.Is(err, errTelemetryStore) || completed != 4 {
		t.Fatalf("completed = %d, err = %v; want 4 and d-b's failure", completed, err)
	}
	// d-b stays pending and the cursor still moves past it, so the pass ends.
	if got := spy.cursors(); !slices.Equal(got, []shared.ID{"", "d-b", "d-d"}) {
		t.Fatalf("page cursors = %v, want [\"\" d-b d-d]", got)
	}
	if got := spy.sizes(); !slices.Equal(got, []int{2, 2, 1}) {
		t.Fatalf("page sizes = %v, want [2 2 1]", got)
	}
	if got := f.status(t, "eng-1", "d-b"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-b = %s, want pending for the next pass", got)
	}
}

// A full page is followed by one more read, since only a short page ends the pass.
func TestReconcilePendingStopsAtTheFirstShortPage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		batch map[shared.ID][]shared.ID
		want  []int
	}{
		{"nothing pending", map[shared.ID][]shared.ID{"eng-2": {"d-z"}}, []int{0}},
		{"one detection", map[shared.ID][]shared.ID{"eng-1": {"d-a"}}, []int{1}},
		{"exactly one page", map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}}, []int{2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFixture(t, tc.batch)
			f.svc.pendingPage = 2
			spy := f.engagementSpy(t, 0)
			f.telemetry.set(ports.TelemetryReferencesDurable, nil)
			if _, err := f.svc.ReconcilePending(tctx(), "eng-1"); err != nil {
				t.Fatal(err)
			}
			if got := spy.sizes(); !slices.Equal(got, tc.want) {
				t.Fatalf("page sizes = %v, want %v", got, tc.want)
			}
		})
	}
}

// A pass whose second page cannot be read still counts what its first page completed.
func TestReconcilePendingCountsWhatItCompletedBeforeAPageFailure(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}})
	f.svc.pendingPage = 2
	f.engagementSpy(t, 2)
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	if completed, err := f.svc.ReconcilePending(tctx(), "eng-1"); !errors.Is(err, errSpyList) || completed != 2 {
		t.Fatalf("completed = %d, err = %v; want 2 and the read's failure", completed, err)
	}
}
