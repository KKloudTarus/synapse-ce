package analysis

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestVerifyWithdrawalRejectsUnrelatedJudgment(t *testing.T) {
	for _, tc := range []struct {
		name       string
		engagement shared.ID
		subject    shared.ID
		proposer   string
		confirm    bool
	}{
		{"other engagement", "other", "f", "engine", true},
		{"other finding", "eng", "other", "engine", true},
		{"other prover", "eng", "f", "other-engine", true},
		{"unconfirmed", "eng", "f", "engine", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, _, sealer, _ := newSvc()
			old, err := svc.Propose(ctx, tc.proposer, tc.engagement, judgment.CapReachability, judgment.SubjectFinding, tc.subject, judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: judgment.Tier1, Confidence: 100, EntrypointsPresent: true})
			if err != nil {
				t.Fatal(err)
			}
			if tc.confirm {
				if old, err = svc.Verify(ctx, "verifier", tc.engagement, old.ID, 90, "verified", old.Version); err != nil {
					t.Fatal(err)
				}
			}
			now, err := svc.Propose(ctx, "engine", "eng", judgment.CapReachability, judgment.SubjectFinding, "f", judgment.ReachabilityClaim{Reachable: judgment.ReachUnknown, Tier: judgment.Tier1, WithdrawnIDs: []shared.ID{old.ID}})
			if err != nil {
				t.Fatal(err)
			}
			seals := len(sealer.kinds)
			if _, err = svc.Verify(ctx, "verifier", "eng", now.ID, 90, "withdraw", now.Version); err == nil {
				t.Fatal("unrelated judgment accepted")
			}
			if tc.engagement == "eng" && !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("error = %v", err)
			}
			if len(sealer.kinds) != seals {
				t.Fatal("invalid relationship sealed a verdict")
			}
		})
	}
}
