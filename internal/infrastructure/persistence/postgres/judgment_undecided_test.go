package postgres

import (
	"context"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// The reason of an undecided reachability is read back through a new connection pool, as after a restart. A finding
// that was analyzed before the reason existed stays without one.
func TestUndecidedReachabilitySurvivesARestart(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	eid := shared.ID("undecided-" + randHex(t))
	e, err := engagement.New(eid, "", "undecided-test", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ctx, e); err != nil {
		t.Fatal(err)
	}
	repo := NewJudgmentRepository(pool)
	for finding, labels := range map[shared.ID][]string{
		"new": {judgment.UnresolvedReferenceLabel("cpp", judgment.UnresolvedChainedMember)},
		"old": nil,
	} {
		claim := judgment.ReachabilityClaim{Reachable: judgment.ReachUnknown, Tier: judgment.Tier2, BlindConstructs: labels}
		j, err := judgment.New(shared.ID("jid-"+randHex(t)), eid, judgment.CapReachability, judgment.SubjectFinding, finding, claim, judgment.ProofActorCppSymbolScan, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Save(ctx, j); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.SetVerdictState(ctx, eid, j.ID, 100, judgment.StateConfirmed, judgment.ProofActorCppSymbolEngine, "undecided", 1); err != nil {
			t.Fatal(err)
		}
	}
	pool.Close()

	reopened, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer reopened.Close()
		_, _ = reopened.Exec(ctx, "DELETE FROM judgments WHERE engagement_id=$1", eid.String())
		_, _ = reopened.Exec(ctx, "DELETE FROM engagements WHERE id=$1", eid.String())
	})
	js, err := NewJudgmentRepository(reopened).ListByEngagement(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := judgment.UnresolvedReachability(js), map[string][]string{"new": {judgment.UnresolvedChainedMember}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons after a restart = %v, want %v", got, want)
	}
}
