package judgment

import (
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func undecidedJudgment(id string, at int64, state State, reasons ...string) Judgment {
	claim := ReachabilityClaim{Reachable: ReachUnknown, Tier: Tier2}
	for _, r := range reasons {
		claim.BlindConstructs = append(claim.BlindConstructs, UnresolvedReferenceLabel("cpp", r))
	}
	j := Judgment{Capability: CapReachability, SubjectKind: SubjectFinding, SubjectID: "f", State: state, EvidenceScore: 90, Claim: claim}
	j.ID, j.Audit.CreatedAt = shared.ID(id), time.Unix(at, 0)
	return j
}

func TestUndecidedKeepsOnlyUnresolvedReferences(t *testing.T) {
	c := ReachabilityClaim{Reachable: NotReachable, Tier: Tier2, Confidence: 90, BlindConstructs: []string{
		"reflection", "source fragment:unresolved_reference:unknown_receiver_type", "cpp:unresolved_reference:unqualified_call", "cpp:unresolved_reference:int main() { secret }",
		"cpp:unresolved_reference:chained_member", "cpp:unresolved_reference:chained_member",
	}}
	got := c.Undecided()
	for _, label := range got.BlindConstructs {
		if label != "cpp:unresolved_reference:unqualified_call" && label != "cpp:unresolved_reference:chained_member" {
			t.Fatal("stored a label outside the fixed vocabulary")
		}
	}
	if got.Reachable != ReachUnknown || got.Confidence != 0 || got.SuppressesFinding() || got.Decided() {
		t.Fatalf("undecided claim = %+v", got)
	}
	if want := []string{"chained_member", "unqualified_call"}; !reflect.DeepEqual(got.UnresolvedReasons(), want) {
		t.Fatalf("reasons = %v, want %v", got.UnresolvedReasons(), want)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("the claim must be storable: %v", err)
	}
	if c.UnresolvedReasons() != nil {
		t.Fatal("a claim with a verdict has no undecided reason")
	}
	for code := range unresolvedReasonText {
		if UnresolvedReasonText(code) == "" {
			t.Fatalf("no text for %s", code)
		}
	}
}

func TestUnresolvedReachability(t *testing.T) {
	verdict := func(state ReachabilityState, tier ReachabilityTier, entrypoints bool) Judgment {
		j := undecidedJudgment("v", 9, StateConfirmed)
		j.Claim = ReachabilityClaim{Reachable: state, Tier: tier, Confidence: 90, EntrypointsPresent: entrypoints}
		return j
	}
	by := func(proposer string, j Judgment) Judgment { j.ProposedBy = proposer; return j }
	old := undecidedJudgment("a", 1, StateConfirmed, UnresolvedChainedMember)
	for _, tc := range []struct {
		name string
		js   []Judgment
		want []string
	}{
		{"none", nil, nil},
		{"recorded", []Judgment{old}, []string{UnresolvedChainedMember}},
		{"not confirmed", []Judgment{undecidedJudgment("a", 1, StateProposed, UnresolvedChainedMember)}, nil},
		{"latest wins in any order", []Judgment{undecidedJudgment("b", 2, StateConfirmed, UnresolvedUnqualifiedCall), old}, []string{UnresolvedUnqualifiedCall}},
		{"withdrawn", []Judgment{old, undecidedJudgment("b", 2, StateConfirmed)}, nil},
		{"another proposer without a reason", []Judgment{old, by("agent:s1", undecidedJudgment("b", 2, StateConfirmed))}, []string{UnresolvedChainedMember}},
		{"two proposers", []Judgment{old, by("other", undecidedJudgment("b", 2, StateConfirmed, UnresolvedUnqualifiedCall, UnresolvedChainedMember))}, []string{UnresolvedChainedMember, UnresolvedUnqualifiedCall}},
		{"reachable at a lower tier", []Judgment{old, verdict(Reachable, Tier1, false)}, nil},
		{"proven not reachable", []Judgment{old, verdict(NotReachable, Tier2, true)}, nil},
		{"unproven negative", []Judgment{old, verdict(NotReachable, Tier2, false)}, []string{UnresolvedChainedMember}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnresolvedReachability(tc.js)["f"]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reasons = %v, want %v", got, tc.want)
			}
		})
	}
}

// An undecided claim must not take the place of a verdict, whatever the tiers and the order.
func TestUndecidedNeverSupersedesAVerdict(t *testing.T) {
	undecided := ReachabilityClaim{Reachable: ReachUnknown, Tier: Tier2}
	for _, verdict := range []ReachabilityClaim{
		{Reachable: Reachable, Tier: Tier1}, {Reachable: ConditionallyReachable, Tier: Tier1}, {Reachable: NotReachable, Tier: Tier1},
	} {
		if undecided.Supersedes(verdict) {
			t.Errorf("undecided supersedes %+v", verdict)
		}
		if !verdict.Supersedes(undecided) {
			t.Errorf("%+v does not supersede undecided", verdict)
		}
	}
}
