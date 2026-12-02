package postgres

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

// pendingRow is the fixture's admission moved to another engagement, detection and tenant.
func (f detectionProvenancePostgresFixture) pendingRow(t *testing.T, tenant, engagement, detection shared.ID) (detectionprovenance.Current, detectionprovenance.Transition) {
	t.Helper()
	current, received := f.admission(t)
	current.TenantID, current.EngagementID, current.DetectionID = tenant, engagement, detection
	received.TenantID, received.EngagementID, received.DetectionID = tenant, engagement, detection
	return current, received
}

func pendingKeys(rows []detectionprovenance.Current) []string {
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = row.EngagementID.String() + "/" + row.DetectionID.String()
	}
	return out
}

// ListPending pages through the tenant's pending detections in the database's own order, each row once.
// The expected order comes from the same ORDER BY run in SQL, since the text collation of the database
// decides it, not Go's byte order.
func TestDetectionProvenanceRepositoryListPendingPages(t *testing.T) {
	fixture := newDetectionProvenancePostgresFixture(t)
	ctx := shared.WithTenant(context.Background(), fixture.tenant)
	otherCtx := shared.WithTenant(context.Background(), fixture.otherTenant)
	repo := mustNewDetectionProvenanceRepository(t, fixture.pool)

	second := shared.ID(fixture.engagement.String() + "-b")
	if _, err := fixture.pool.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,$1)`, second.String(), fixture.tenant.String()); err != nil {
		t.Fatalf("seed second engagement: %v", err)
	}
	for _, in := range []struct {
		tenant, engagement shared.ID
		n                  int
	}{{fixture.tenant, fixture.engagement, 5}, {fixture.tenant, second, 3}, {fixture.otherTenant, fixture.otherEngage, 2}} {
		for i := range in.n {
			current, received := fixture.pendingRow(t, in.tenant, in.engagement, shared.ID(fmt.Sprintf("%s-d%d", fixture.detection, i)))
			if err := repo.AdmitPending(shared.WithTenant(context.Background(), in.tenant), current, received); err != nil {
				t.Fatalf("admit %s/%d: %v", in.engagement, i, err)
			}
		}
	}
	// One of the first engagement's detections is broken, so it is no longer pending.
	broken := detectionprovenance.Transition{
		TenantID: fixture.tenant, EngagementID: fixture.engagement, DetectionID: shared.ID(fixture.detection.String() + "-d2"), Sequence: 2,
		Kind: detectionprovenance.Broken, Status: detectionprovenance.StatusBroken, Reason: "paging test", OccurredAt: fixture.at.Add(time.Minute),
	}
	if err := repo.AppendTransition(ctx, broken); err != nil {
		t.Fatalf("break a detection: %v", err)
	}

	rows, err := fixture.pool.Query(ctx, `SELECT engagement_id||'/'||detection_id FROM detection_provenance_current
		WHERE tenant_id=$1 AND status='pending' ORDER BY engagement_id, detection_id`, fixture.tenant.String())
	if err != nil {
		t.Fatalf("expected order: %v", err)
	}
	var want []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		want = append(want, key)
	}
	rows.Close()
	if len(want) != 7 {
		t.Fatalf("the fixture has %d pending rows, want 7 (5+3 minus the broken one)", len(want))
	}

	const limit = 3
	var got []string
	var sizes []int
	var cursor ports.PendingCursor
	for range 10 {
		page, err := repo.ListPending(ctx, cursor, limit)
		if err != nil {
			t.Fatalf("list pending after %+v: %v", cursor, err)
		}
		sizes = append(sizes, len(page))
		got = append(got, pendingKeys(page)...)
		for _, row := range page {
			if row.TenantID != fixture.tenant || row.Status != detectionprovenance.StatusPending || len(row.PendingInput) == 0 {
				t.Fatalf("page row = %+v, want a pending row of this tenant with its input", row)
			}
		}
		if len(page) < limit {
			break
		}
		last := page[len(page)-1]
		cursor = ports.PendingCursor{EngagementID: last.EngagementID, DetectionID: last.DetectionID}
	}
	if !slices.Equal(got, want) || !slices.Equal(sizes, []int{3, 3, 1}) {
		t.Fatalf("pages of %v returned %v, want pages of [3 3 1] covering %v", sizes, got, want)
	}

	// The cursor is exclusive, and need not name a row.
	whole, err := repo.ListPending(ctx, ports.PendingCursor{}, 100)
	if err != nil || !slices.Equal(pendingKeys(whole), want) {
		t.Fatalf("one page of 100 = %v (err %v), want %v", pendingKeys(whole), err, want)
	}
	third := whole[2]
	after, err := repo.ListPending(ctx, ports.PendingCursor{EngagementID: third.EngagementID, DetectionID: third.DetectionID}, 100)
	if err != nil || !slices.Equal(pendingKeys(after), want[3:]) {
		t.Fatalf("after the third row = %v (err %v), want %v", pendingKeys(after), err, want[3:])
	}
	beyond, err := repo.ListPending(ctx, ports.PendingCursor{EngagementID: "zzzz", DetectionID: "zzzz"}, 100)
	if err != nil || len(beyond) != 0 {
		t.Fatalf("a cursor past the last row = %v (err %v), want none", pendingKeys(beyond), err)
	}

	// Another tenant sees only its own two rows.
	others, err := repo.ListPending(otherCtx, ports.PendingCursor{}, 100)
	if err != nil || len(others) != 2 {
		t.Fatalf("other tenant's pending = %v (err %v), want 2 rows", pendingKeys(others), err)
	}
	for _, row := range others {
		if row.TenantID != fixture.otherTenant {
			t.Fatalf("other tenant saw %+v", row)
		}
	}

	for _, bad := range []int{0, -4} {
		if _, err := repo.ListPending(ctx, ports.PendingCursor{}, bad); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("limit %d: err = %v, want validation", bad, err)
		}
	}
}
