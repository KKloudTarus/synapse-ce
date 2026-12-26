package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
)

type retryReachabilityAnalyzer struct{ path string }

func (a retryReachabilityAnalyzer) Analyze(context.Context, string, []string) (*reachability.Analysis, error) {
	return &reachability.Analysis{
		Entrypoints: []string{"main"},
		Results:     []reachability.Result{{Symbol: "dep.fn", Reachable: true, Path: []string{a.path}}},
	}, nil
}

type retryReachabilitySealer struct{ fail bool }

func (s *retryReachabilitySealer) Seal(_ context.Context, eid shared.ID, kind string, _ []byte, by string) (evidence.Evidence, error) {
	if s.fail && kind == analysis.VerdictEvidenceKind {
		return evidence.Evidence{}, errors.New("confirmation unavailable")
	}
	return evidence.Evidence{ID: "evidence", EngagementID: eid, Kind: kind, CreatedBy: by}, nil
}

func TestReachabilityConfirmationRetryAfterPostgresRoundTrip(t *testing.T) {
	_, pool := setupTestDB(t)
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	clock := aupTestClock{now: time.Now().UTC()}
	eid := shared.ID("reachability-retry")
	e, err := engagement.New(eid, "", "reachability-retry", "", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ctx, e); err != nil {
		t.Fatal(err)
	}
	repo := NewJudgmentRepository(pool)
	sealer := &retryReachabilitySealer{fail: true}
	audit := NewAuditLog(pool)
	service, err := analysis.NewService(repo, sealer, audit, clock, &postgresLineageIDs{prefix: "retry"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := reachproof.NewCoordinator(retryReachabilityAnalyzer{path: "src/caf\xff.go"}, service, audit, clock)
	if err != nil {
		t.Fatal(err)
	}
	subjects := []ports.ReachabilitySubject{{FindingID: "finding", Symbols: []string{"dep.fn"}}}
	if n, err := c.Record(ctx, eid, "/src", subjects); err == nil || n != 0 {
		t.Fatalf("first confirmation = %d, %v; want failure", n, err)
	}
	js, err := repo.ListByEngagement(ctx, eid)
	if err != nil || len(js) != 1 || js[0].State != judgment.StateProposed {
		t.Fatalf("stored proposal = %+v, %v", js, err)
	}
	id := js[0].ID
	sealer.fail = false
	if n, err := c.Record(ctx, eid, "/src", subjects); err != nil || n != 1 {
		t.Fatalf("retry = %d, %v; want one confirmation", n, err)
	}
	js, err = repo.ListByEngagement(ctx, eid)
	if err != nil || len(js) != 1 || js[0].ID != id || !js[0].Publishable() {
		t.Fatalf("judgments after retry = %+v, %v; want same confirmed proposal", js, err)
	}
}
