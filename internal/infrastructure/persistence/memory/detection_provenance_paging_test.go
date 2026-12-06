package memory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func admitPending(t *testing.T, store *DetectionProvenanceStore, tenant, engagement, detection shared.ID) {
	t.Helper()
	current, received := provenanceAdmission(tenant, engagement, detection, time.Unix(1000, 0).UTC())
	if err := store.AdmitPending(shared.WithTenant(context.Background(), tenant), current, received); err != nil {
		t.Fatalf("admit %s/%s: %v", engagement, detection, err)
	}
}

// breakDetection ends a pending detection's life as broken, so it is no longer pending.
func breakDetection(t *testing.T, store *DetectionProvenanceStore, tenant, engagement, detection shared.ID) {
	t.Helper()
	current, _ := provenanceAdmission(tenant, engagement, detection, time.Unix(1000, 0).UTC())
	transition := provenanceTransition(current, detectionprovenance.Broken, detectionprovenance.StatusBroken, time.Unix(1001, 0).UTC())
	transition.Reason = "paging test"
	if err := store.AppendTransition(shared.WithTenant(context.Background(), tenant), transition); err != nil {
		t.Fatalf("break %s/%s: %v", engagement, detection, err)
	}
}

func pendingKeys(rows []detectionprovenance.Current) []string {
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = row.EngagementID.String() + "/" + row.DetectionID.String()
	}
	return out
}

// readAllPending pages through the tenant's pending detections the way a reconcile pass does and reports
// each page's keys.
func readAllPending(t *testing.T, store *DetectionProvenanceStore, tenant shared.ID, limit int) [][]string {
	t.Helper()
	ctx := shared.WithTenant(context.Background(), tenant)
	var pages [][]string
	var cursor ports.PendingCursor
	for range 50 {
		page, err := store.ListPending(ctx, cursor, limit)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, pendingKeys(page))
		if len(page) < limit {
			return pages
		}
		last := page[len(page)-1]
		cursor = ports.PendingCursor{EngagementID: last.EngagementID, DetectionID: last.DetectionID}
	}
	t.Fatal("paging did not end after 50 pages")
	return nil
}

// Pages cover the tenant's pending detections once each, in engagement and detection order, and nothing
// else: not another tenant's, and not one that is no longer pending.
func TestListPendingPagesCoverEachPendingDetectionOnce(t *testing.T) {
	store := NewDetectionProvenanceStore()
	for _, d := range []shared.ID{"d1", "d2", "d3", "d4", "d5"} {
		admitPending(t, store, "t1", "e1", d)
	}
	for _, d := range []shared.ID{"d1", "d2", "d3"} {
		admitPending(t, store, "t1", "e2", d)
	}
	admitPending(t, store, "t2", "e9", "d1")   // another tenant's
	breakDetection(t, store, "t1", "e1", "d3") // no longer pending

	pages := readAllPending(t, store, "t1", 3)
	want := [][]string{{"e1/d1", "e1/d2", "e1/d4"}, {"e1/d5", "e2/d1", "e2/d2"}, {"e2/d3"}}
	if !slices.EqualFunc(pages, want, slices.Equal[[]string]) {
		t.Fatalf("pages = %v, want %v", pages, want)
	}
}

// The cursor is exclusive: the row it names is not returned again.
func TestListPendingStartsStrictlyAfterTheCursor(t *testing.T) {
	store := NewDetectionProvenanceStore()
	for _, d := range []shared.ID{"d1", "d2", "d3"} {
		admitPending(t, store, "t1", "e1", d)
	}
	admitPending(t, store, "t1", "e2", "d1")
	ctx := shared.WithTenant(context.Background(), "t1")
	for _, tc := range []struct {
		after ports.PendingCursor
		want  []string
	}{
		{ports.PendingCursor{}, []string{"e1/d1", "e1/d2", "e1/d3", "e2/d1"}},
		{ports.PendingCursor{EngagementID: "e1", DetectionID: "d2"}, []string{"e1/d3", "e2/d1"}},
		{ports.PendingCursor{EngagementID: "e1", DetectionID: "d3"}, []string{"e2/d1"}},
		{ports.PendingCursor{EngagementID: "e2", DetectionID: "d1"}, []string{}},
		{ports.PendingCursor{EngagementID: "e1", DetectionID: "zz"}, []string{"e2/d1"}}, // a cursor need not be a row
		{ports.PendingCursor{EngagementID: "e0", DetectionID: "zz"}, []string{"e1/d1", "e1/d2", "e1/d3", "e2/d1"}},
	} {
		got, err := store.ListPending(ctx, tc.after, 10)
		if err != nil {
			t.Fatal(err)
		}
		if keys := pendingKeys(got); !slices.Equal(keys, tc.want) {
			t.Errorf("after %+v: %v, want %v", tc.after, keys, tc.want)
		}
	}
}

// Rows that stop being pending between pages do not shift the pages that follow: the cursor names a key,
// not a count.
func TestListPendingIsStableWhileRowsLeaveThePendingSet(t *testing.T) {
	store := NewDetectionProvenanceStore()
	for i := range 7 {
		admitPending(t, store, "t1", "e1", shared.ID(fmt.Sprintf("d%d", i)))
	}
	ctx := shared.WithTenant(context.Background(), "t1")
	first, err := store.ListPending(ctx, ports.PendingCursor{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range first { // the pass finishes what it read
		breakDetection(t, store, "t1", row.EngagementID, row.DetectionID)
	}
	last := first[len(first)-1]
	second, err := store.ListPending(ctx, ports.PendingCursor{EngagementID: last.EngagementID, DetectionID: last.DetectionID}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pendingKeys(second), []string{"e1/d3", "e1/d4", "e1/d5"}; !slices.Equal(got, want) {
		t.Fatalf("second page = %v, want %v", got, want)
	}
}

func TestListPendingNeedsAPositiveLimitAndCapsIt(t *testing.T) {
	store := NewDetectionProvenanceStore()
	ctx := shared.WithTenant(context.Background(), "t1")
	for _, limit := range []int{0, -1} {
		if _, err := store.ListPending(ctx, ports.PendingCursor{}, limit); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("limit %d: err = %v, want validation", limit, err)
		}
	}
	for i := range ports.MaxPendingPage + 5 {
		admitPending(t, store, "t1", "e1", shared.ID(fmt.Sprintf("d%05d", i)))
	}
	page, err := store.ListPending(ctx, ports.PendingCursor{}, 10*ports.MaxPendingPage)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != ports.MaxPendingPage {
		t.Fatalf("a limit past the cap returned %d rows, want %d", len(page), ports.MaxPendingPage)
	}
}

func TestListPendingReturnsCopiesOfThePendingInput(t *testing.T) {
	store := NewDetectionProvenanceStore()
	admitPending(t, store, "t1", "e1", "d1")
	ctx := shared.WithTenant(context.Background(), "t1")
	page, err := store.ListPending(ctx, ports.PendingCursor{}, 10)
	if err != nil || len(page) != 1 {
		t.Fatalf("page = %v, err = %v", page, err)
	}
	want := string(page[0].PendingInput)
	page[0].PendingInput[0] ^= 0xff
	again, err := store.ListPending(ctx, ports.PendingCursor{}, 10)
	if err != nil || len(again) != 1 || string(again[0].PendingInput) != want {
		t.Fatalf("a caller changed the stored pending input: %q, want %q (err %v)", again[0].PendingInput, want, err)
	}
}

func TestListPendingNeedsATenant(t *testing.T) {
	store := NewDetectionProvenanceStore()
	if _, err := store.ListPending(context.Background(), ports.PendingCursor{}, 10); err == nil {
		t.Fatal("ListPending without a tenant in the context succeeded")
	}
}

// readEngagementPending pages through one engagement's pending detections the way ReconcilePending does.
func readEngagementPending(t *testing.T, store *DetectionProvenanceStore, tenant, engagement shared.ID, limit int) [][]string {
	t.Helper()
	ctx := shared.WithTenant(context.Background(), tenant)
	var pages [][]string
	var after shared.ID
	for range 50 {
		page, err := store.ListEngagementPending(ctx, engagement, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page {
			if row.TenantID != tenant || row.EngagementID != engagement || row.Status != detectionprovenance.StatusPending || len(row.PendingInput) == 0 {
				t.Fatalf("page row = %+v, want a pending row of %s/%s with its input", row, tenant, engagement)
			}
		}
		pages = append(pages, pendingKeys(page))
		if len(page) < limit {
			return pages
		}
		after = page[len(page)-1].DetectionID
	}
	t.Fatal("paging did not end after 50 pages")
	return nil
}

// An engagement's pages cover its own pending detections once each, in detection order: not another
// engagement's, not another tenant's with the same engagement id, and not one that is no longer pending.
func TestListEngagementPendingPagesCoverOnlyThatEngagement(t *testing.T) {
	store := NewDetectionProvenanceStore()
	for _, d := range []shared.ID{"d5", "d1", "d4", "d2", "d3", "d6"} {
		admitPending(t, store, "t1", "e1", d)
	}
	admitPending(t, store, "t1", "e0", "d9") // sorts before e1
	admitPending(t, store, "t1", "e2", "d0") // sorts after e1
	admitPending(t, store, "t2", "e1", "d0") // another tenant's engagement of the same id
	breakDetection(t, store, "t1", "e1", "d3")

	pages := readEngagementPending(t, store, "t1", "e1", 2)
	want := [][]string{{"e1/d1", "e1/d2"}, {"e1/d4", "e1/d5"}, {"e1/d6"}}
	if !slices.EqualFunc(pages, want, slices.Equal[[]string]) {
		t.Fatalf("pages = %v, want %v", pages, want)
	}
	if got := readEngagementPending(t, store, "t2", "e1", 10); !slices.EqualFunc(got, [][]string{{"e1/d0"}}, slices.Equal[[]string]) {
		t.Fatalf("the other tenant's pages = %v, want only its own e1/d0", got)
	}
	if got := readEngagementPending(t, store, "t1", "e-none", 10); !slices.EqualFunc(got, [][]string{{}}, slices.Equal[[]string]) {
		t.Fatalf("an engagement without pending rows = %v, want one empty page", got)
	}
}

// The cursor is exclusive, need not name a row, and a row that leaves the pending set does not shift the
// rows after it.
func TestListEngagementPendingStartsStrictlyAfterTheCursor(t *testing.T) {
	store := NewDetectionProvenanceStore()
	for _, d := range []shared.ID{"d1", "d2", "d3", "d4"} {
		admitPending(t, store, "t1", "e1", d)
	}
	ctx := shared.WithTenant(context.Background(), "t1")
	breakDetection(t, store, "t1", "e1", "d2") // left the set after a page that ended on it
	for _, tc := range []struct {
		after shared.ID
		want  []string
	}{
		{"", []string{"e1/d1", "e1/d3", "e1/d4"}},
		{"d1", []string{"e1/d3", "e1/d4"}},
		{"d2", []string{"e1/d3", "e1/d4"}},
		{"d25", []string{"e1/d3", "e1/d4"}},
		{"d4", []string{}},
		{"zz", []string{}},
	} {
		got, err := store.ListEngagementPending(ctx, "e1", tc.after, 10)
		if err != nil {
			t.Fatal(err)
		}
		if keys := pendingKeys(got); !slices.Equal(keys, tc.want) {
			t.Errorf("after %q: %v, want %v", tc.after, keys, tc.want)
		}
	}
}

func TestListEngagementPendingValidatesItsArgumentsAndCapsTheLimit(t *testing.T) {
	store := NewDetectionProvenanceStore()
	ctx := shared.WithTenant(context.Background(), "t1")
	for _, limit := range []int{0, -1} {
		if _, err := store.ListEngagementPending(ctx, "e1", "", limit); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("limit %d: err = %v, want validation", limit, err)
		}
	}
	if _, err := store.ListEngagementPending(ctx, "", "", 10); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("no engagement: err = %v, want validation", err)
	}
	if _, err := store.ListEngagementPending(context.Background(), "e1", "", 10); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("no tenant: err = %v, want validation", err)
	}
	for i := range ports.MaxPendingPage + 5 {
		admitPending(t, store, "t1", "e1", shared.ID(fmt.Sprintf("d%05d", i)))
	}
	page, err := store.ListEngagementPending(ctx, "e1", "", 10*ports.MaxPendingPage)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != ports.MaxPendingPage {
		t.Fatalf("a limit past the cap returned %d rows, want %d", len(page), ports.MaxPendingPage)
	}
}

func TestListEngagementPendingReturnsCopiesOfThePendingInput(t *testing.T) {
	store := NewDetectionProvenanceStore()
	admitPending(t, store, "t1", "e1", "d1")
	ctx := shared.WithTenant(context.Background(), "t1")
	page, err := store.ListEngagementPending(ctx, "e1", "", 10)
	if err != nil || len(page) != 1 {
		t.Fatalf("page = %v, err = %v", page, err)
	}
	want := string(page[0].PendingInput)
	page[0].PendingInput[0] ^= 0xff
	again, err := store.ListEngagementPending(ctx, "e1", "", 10)
	if err != nil || len(again) != 1 || string(again[0].PendingInput) != want {
		t.Fatalf("a caller changed the stored pending input: %q, want %q (err %v)", again[0].PendingInput, want, err)
	}
}
