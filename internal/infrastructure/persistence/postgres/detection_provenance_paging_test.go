package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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

// ListEngagementPending pages through one engagement's pending detections in the database's own order,
// each row once, and returns nothing of another engagement or another tenant, even when asked for the
// other tenant's engagement by its id.
func TestDetectionProvenanceRepositoryListEngagementPendingPages(t *testing.T) {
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
	}{{fixture.tenant, fixture.engagement, 6}, {fixture.tenant, second, 3}, {fixture.otherTenant, fixture.otherEngage, 2}} {
		for i := range in.n {
			current, received := fixture.pendingRow(t, in.tenant, in.engagement, shared.ID(fmt.Sprintf("%s-d%d", fixture.detection, i)))
			if err := repo.AdmitPending(shared.WithTenant(context.Background(), in.tenant), current, received); err != nil {
				t.Fatalf("admit %s/%d: %v", in.engagement, i, err)
			}
		}
	}
	broken := detectionprovenance.Transition{
		TenantID: fixture.tenant, EngagementID: fixture.engagement, DetectionID: shared.ID(fixture.detection.String() + "-d2"), Sequence: 2,
		Kind: detectionprovenance.Broken, Status: detectionprovenance.StatusBroken, Reason: "paging test", OccurredAt: fixture.at.Add(time.Minute),
	}
	if err := repo.AppendTransition(ctx, broken); err != nil {
		t.Fatalf("break a detection: %v", err)
	}

	rows, err := fixture.pool.Query(ctx, `SELECT engagement_id||'/'||detection_id FROM detection_provenance_current
		WHERE tenant_id=$1 AND engagement_id=$2 AND status='pending' ORDER BY detection_id`, fixture.tenant.String(), fixture.engagement.String())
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
	if len(want) != 5 {
		t.Fatalf("the engagement has %d pending rows, want 5 (6 minus the broken one)", len(want))
	}

	const limit = 2
	var got []string
	var sizes []int
	var after shared.ID
	for range 10 {
		page, err := repo.ListEngagementPending(ctx, fixture.engagement, after, limit)
		if err != nil {
			t.Fatalf("list engagement pending after %q: %v", after, err)
		}
		sizes = append(sizes, len(page))
		got = append(got, pendingKeys(page)...)
		for _, row := range page {
			if row.TenantID != fixture.tenant || row.EngagementID != fixture.engagement || row.Status != detectionprovenance.StatusPending || len(row.PendingInput) == 0 {
				t.Fatalf("page row = %+v, want a pending row of this engagement with its input", row)
			}
		}
		if len(page) < limit {
			break
		}
		after = page[len(page)-1].DetectionID
	}
	if !slices.Equal(got, want) || !slices.Equal(sizes, []int{2, 2, 1}) {
		t.Fatalf("pages of %v returned %v, want pages of [2 2 1] covering %v", sizes, got, want)
	}

	// The cursor is exclusive and need not name a row.
	whole, err := repo.ListEngagementPending(ctx, fixture.engagement, "", 100)
	if err != nil || !slices.Equal(pendingKeys(whole), want) {
		t.Fatalf("one page of 100 = %v (err %v), want %v", pendingKeys(whole), err, want)
	}
	rest, err := repo.ListEngagementPending(ctx, fixture.engagement, whole[1].DetectionID, 100)
	if err != nil || !slices.Equal(pendingKeys(rest), want[2:]) {
		t.Fatalf("after the second row = %v (err %v), want %v", pendingKeys(rest), err, want[2:])
	}
	beyond, err := repo.ListEngagementPending(ctx, fixture.engagement, "zzzz", 100)
	if err != nil || len(beyond) != 0 {
		t.Fatalf("a cursor past the last row = %v (err %v), want none", pendingKeys(beyond), err)
	}

	// The second engagement and the other tenant see their own rows only.
	if page, err := repo.ListEngagementPending(ctx, second, "", 100); err != nil || len(page) != 3 {
		t.Fatalf("second engagement = %v (err %v), want its 3 rows", pendingKeys(page), err)
	}
	if page, err := repo.ListEngagementPending(otherCtx, fixture.otherEngage, "", 100); err != nil || len(page) != 2 || page[0].TenantID != fixture.otherTenant {
		t.Fatalf("other tenant's engagement = %v (err %v), want its 2 rows", pendingKeys(page), err)
	}
	if page, err := repo.ListEngagementPending(ctx, fixture.otherEngage, "", 100); err != nil || len(page) != 0 {
		t.Fatalf("this tenant reading the other tenant's engagement = %v (err %v), want none", pendingKeys(page), err)
	}
	if page, err := repo.ListEngagementPending(otherCtx, fixture.engagement, "", 100); err != nil || len(page) != 0 {
		t.Fatalf("the other tenant reading this tenant's engagement = %v (err %v), want none", pendingKeys(page), err)
	}

	// A limit past the cap returns one capped page.
	if _, err := fixture.pool.Exec(ctx, `INSERT INTO detection_provenance_current(tenant_id,engagement_id,detection_id,status,pending_input,updated_at)
		SELECT $1,$2,'cap-'||lpad(g::text,5,'0'),'pending','\x00',now() FROM generate_series(1,$3::int) g`,
		fixture.tenant.String(), second.String(), ports.MaxPendingPage+5); err != nil {
		t.Fatalf("seed a backlog past the cap: %v", err)
	}
	if page, err := repo.ListEngagementPending(ctx, second, "", 10*ports.MaxPendingPage); err != nil || len(page) != ports.MaxPendingPage {
		t.Fatalf("a limit past the cap returned %d rows (err %v), want %d", len(page), err, ports.MaxPendingPage)
	}

	for _, bad := range []int{0, -4} {
		if _, err := repo.ListEngagementPending(ctx, fixture.engagement, "", bad); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("limit %d: err = %v, want validation", bad, err)
		}
	}
	if _, err := repo.ListEngagementPending(ctx, "", "", 10); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("no engagement: err = %v, want validation", err)
	}
	if _, err := repo.ListEngagementPending(context.Background(), fixture.engagement, "", 10); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("no tenant: err = %v, want validation", err)
	}
}

// TestEngagementPendingPagesReadThePendingIndex (#1822): every v2 batch reads its engagement's pending
// detections, so a page must come from the pending-only index of migration 0285 with the tenant, the
// engagement and the cursor all in the index condition, and read none of the engagement's complete rows.
// The plan checked is the generic one, which a cached prepared statement runs, under a role that RLS
// applies to. With the status bound as a parameter the generic plan reads the primary key instead.
func TestEngagementPendingPagesReadThePendingIndex(t *testing.T) {
	sharedDSN := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if sharedDSN == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	// The plan depends on the table's statistics. On the shared test database other tests leave
	// thousands of pending rows behind, and the planner then reads the engagement index and sorts. The
	// plan is checked on a database of its own, with the shape production has: an engagement whose
	// detections are mostly complete and a few pending, analyzed.
	t.Setenv("SYNAPSE_TEST_DB_DSN", isolatedIntegrationDatabase(t, context.Background(), sharedDSN))
	fixture := newDetectionProvenancePostgresFixture(t)
	requirePendingIndex(t, fixture.pool.QueryRow(context.Background(), pendingIndexQuery))
	if _, err := fixture.pool.Exec(context.Background(), `INSERT INTO detection_provenance_current(tenant_id,engagement_id,detection_id,status,evidence_id,pending_input,updated_at)
		SELECT $1,$2,'plan-'||lpad(g::text,5,'0'),CASE WHEN g % 1000 = 0 THEN 'pending' ELSE 'complete' END,
			CASE WHEN g % 1000 = 0 THEN NULL ELSE 'plan-ev-'||g END,'\x00',now()
		FROM generate_series(1,5000) g`, fixture.tenant.String(), fixture.engagement.String()); err != nil {
		t.Fatalf("seed an engagement of mostly complete detections: %v", err)
	}
	if _, err := fixture.pool.Exec(context.Background(), `ANALYZE detection_provenance_current`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	role := newDetectionProvenanceRLSRole(t, fixture)
	var plan []byte
	err := withDetectionProvenanceRLSRole(context.Background(), fixture.pool, fixture.tenant, role, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		results, err := tx.Conn().PgConn().Exec(context.Background(), `EXPLAIN (FORMAT JSON, GENERIC_PLAN) `+listEngagementPendingProvenanceSQL).ReadAll()
		if err != nil {
			return err
		}
		if len(results) != 1 || len(results[0].Rows) != 1 {
			t.Fatalf("explain returned %d results", len(results))
		}
		plan = results[0].Rows[0][0]
		return nil
	})
	if err != nil {
		t.Fatalf("explain the engagement pending page: %v", err)
	}
	var explained []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal(plan, &explained); err != nil || len(explained) != 1 {
		t.Fatalf("decode plan: %v\n%s", err, plan)
	}
	scan := findPlanNode(explained[0].Plan, func(node map[string]any) bool { _, ok := node["Index Name"]; return ok })
	if scan == nil || scan["Index Name"] != pendingIndex {
		t.Fatalf("the generic plan of an engagement pending page does not read %s:\n%s", pendingIndex, plan)
	}
	cond, _ := scan["Index Cond"].(string)
	for _, want := range []string{"tenant_id = $1", "engagement_id = $2", "detection_id > $3"} {
		if !strings.Contains(cond, want) {
			t.Fatalf("%s is not an index condition (%q):\n%s", want, cond, plan)
		}
	}
	if filter, ok := scan["Filter"]; ok {
		t.Fatalf("the pending index scan still filters rows (%v):\n%s", filter, plan)
	}
	if sort := findPlanNode(explained[0].Plan, func(node map[string]any) bool { return node["Node Type"] == "Sort" }); sort != nil {
		t.Fatalf("the page is sorted after the scan instead of read in index order:\n%s", plan)
	}
}
