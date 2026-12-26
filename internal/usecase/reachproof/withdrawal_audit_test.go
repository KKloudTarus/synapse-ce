package reachproof

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

type withdrawalAudit struct {
	entries     []ports.AuditEntry
	failVerdict bool
}

func (a *withdrawalAudit) Record(_ context.Context, e ports.AuditEntry) error {
	if e.Action == "judgment.superseded" {
		return errors.New("audit unavailable")
	}
	a.entries = append(a.entries, e)
	return nil
}
func (a *withdrawalAudit) RecordOnce(_ context.Context, e ports.AuditEntry) error {
	if a.failVerdict && e.Action == "judgment.verdict" {
		return errors.New("audit unavailable")
	}
	a.entries = append(a.entries, e)
	return nil
}

func TestWithdrawalAuditSurvivesDeliveryFailure(t *testing.T) {
	for _, failVerdict := range []bool{false, true} {
		t.Run(map[bool]string{false: "supplemental audit", true: "verdict outbox"}[failVerdict], func(t *testing.T) {
			ctx := context.Background()
			store := memory.NewJudgmentStore()
			audit := &withdrawalAudit{}
			service, err := analysis.NewService(store, &failingSealer{}, audit, fakeClock{}, &countingIDs{})
			if err != nil {
				t.Fatal(err)
			}
			negative, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "x"}}, complete: true}, service, audit, fakeClock{})
			if err != nil {
				t.Fatal(err)
			}
			subjects := []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"x"}}}
			if n, err := negative.Record(ctx, "eng", "/src", subjects); err != nil || n != 1 {
				t.Fatalf("negative %d %v", n, err)
			}
			initial, err := service.List(ctx, "eng")
			if err != nil || len(initial) != 1 {
				t.Fatalf("initial %v %v", initial, err)
			}
			audit.failVerdict = failVerdict
			if _, err := negative.RecordAnswerable(ctx, "eng", "/src", subjects, nil, errors.New("no coverage")); err == nil {
				t.Fatal("expected error")
			}
			audit.failVerdict = false
			if _, err := negative.RecordAnswerable(ctx, "eng", "/src", subjects, nil, errors.New("no coverage")); err == nil {
				t.Fatal("expected scan error")
			}
			reconciler, err := analysis.NewGovernanceReconciler(store, audit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = reconciler.Reconcile(ctx, "eng"); err != nil {
				t.Fatal(err)
			}
			js, err := service.List(ctx, "eng")
			if err != nil || len(js) != 2 {
				t.Fatalf("judgments %v %v", js, err)
			}
			if got := judgment.WinningReachabilityClaims(js)["f"]; got.SuppressesFinding() {
				t.Fatalf("verdict still suppresses: %+v", got)
			}
			found := 0
			for _, e := range audit.entries {
				if e.Action == "judgment.verdict" && e.Target == js[1].ID.String() && e.Metadata["superseded_id"] == initial[0].ID.String() && e.Metadata["withdrawn_ids"] == `["`+initial[0].ID.String()+`"]` {
					found++
				}
			}
			if found != 1 {
				t.Fatalf("durable verdict audit naming both judgments count=%d entries=%+v", found, audit.entries)
			}
		})
	}
}

func TestWithdrawalNamesEveryActiveNegative(t *testing.T) {
	ctx := context.Background()
	store := memory.NewJudgmentStore()
	audit := &priorAudit{}
	service, err := analysis.NewService(store, &failingSealer{}, audit, fakeClock{}, &countingIDs{})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		j, err := service.Propose(ctx, judgment.ProofActorCallgraphScan, "eng", judgment.CapReachability, judgment.SubjectFinding, "f", judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: judgment.Tier2, Confidence: 100, EntrypointsPresent: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.Verify(ctx, judgment.ProofActorCallgraphEngine, "eng", j.ID, 90, "verified", j.Version); err != nil {
			t.Fatal(err)
		}
	}
	c, err := NewCoordinator(fakeAnalyzer{}, service, audit, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	subjects := []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"x"}}}
	for range 2 {
		_, _ = c.RecordAnswerable(ctx, "eng", "/src", subjects, nil, errors.New("no coverage"))
	}
	js, err := service.List(ctx, "eng")
	if err != nil || len(js) != 3 {
		t.Fatalf("judgments=%v err=%v", js, err)
	}
	claim := js[2].Claim.(judgment.ReachabilityClaim)
	if len(claim.WithdrawnIDs) != 2 || claim.WithdrawnIDs[0] != js[0].ID || claim.WithdrawnIDs[1] != js[1].ID {
		t.Fatalf("withdrawn IDs=%v", claim.WithdrawnIDs)
	}
	for _, e := range audit.entries {
		if e.Action == "judgment.verdict" && e.Target == js[2].ID.String() && e.Metadata["withdrawn_ids"] == `["j1","j2"]` {
			return
		}
	}
	t.Fatal("no audit names both withdrawn IDs")
}
