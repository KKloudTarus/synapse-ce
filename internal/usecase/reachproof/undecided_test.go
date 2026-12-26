package reachproof

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// storingRecorder keeps what the coordinator records, as the judgment store does.
type storingRecorder struct {
	js         []judgment.Judgment
	rationales []string
}

func (r *storingRecorder) Propose(_ context.Context, proposer string, engagementID shared.ID, capability judgment.Capability, kind judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error) {
	n := len(r.js) + 1
	j, err := judgment.New(shared.ID(fmt.Sprintf("j%d", n)), engagementID, capability, kind, subjectID, claim, proposer, time.Unix(int64(n), 0))
	if err == nil {
		r.js = append(r.js, j)
	}
	return j, err
}

func (r *storingRecorder) Verify(_ context.Context, verifier string, _, id shared.ID, score int, rationale string, _ int) (judgment.Judgment, error) {
	for i := range r.js {
		if r.js[i].ID == id {
			r.js[i].State, r.js[i].EvidenceScore, r.js[i].VerifiedBy = judgment.StateConfirmed, score, verifier
			r.rationales = append(r.rationales, rationale)
			return r.js[i], nil
		}
	}
	return judgment.Judgment{}, shared.ErrNotFound
}

func (r *storingRecorder) List(context.Context, shared.ID) ([]judgment.Judgment, error) {
	return r.js, nil
}

func TestRaiseOnlyRecordsAnUnresolvedReferenceAsUndecided(t *testing.T) {
	rec := &storingRecorder{}
	partial := false
	scan := func(tier judgment.ReachabilityTier, language Language, reachable bool, reasons ...string) int {
		t.Helper()
		result := reachability.Result{Symbol: "close", Reachable: reachable}
		for _, reason := range reasons {
			result.BlindConstructs = append(result.BlindConstructs, judgment.UnresolvedReferenceLabel("cpp", reason))
		}
		c, err := NewCoordinatorForLanguage(fakeAnalyzer{res: []reachability.Result{result}, complete: !partial}, rec, &fakeAudit{}, fakeClock{}, tier, language)
		if err != nil {
			t.Fatal(err)
		}
		n, err := c.WithRaiseOnly().Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"close"}}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, step := range []struct {
		name     string
		tier     judgment.ReachabilityTier
		language Language
		reached  bool
		reasons  []string
		minted   int
		want     []string
	}{
		{"nothing seen", judgment.Tier2, LanguageCPP, false, nil, 0, nil},
		{"unresolved", judgment.Tier2, LanguageCPP, false, []string{"chained_member"}, 1, []string{"chained_member"}},
		{"same scan again", judgment.Tier2, LanguageCPP, false, []string{"chained_member"}, 0, []string{"chained_member"}},
		{"another analyzer sees nothing", judgment.Tier2, LanguageRust, false, nil, 0, []string{"chained_member"}},
		{"other reasons", judgment.Tier2, LanguageCPP, false, []string{"unqualified_call", "chained_member"}, 1, []string{"chained_member", "unqualified_call"}},
		{"partial scan sees no call", judgment.Tier2, LanguageCPP, false, nil, 0, []string{"chained_member", "unqualified_call"}},
		{"partial scan adds a reason", judgment.Tier2, LanguageCPP, false, []string{"unknown_receiver_type"}, 1, []string{"chained_member", "unknown_receiver_type", "unqualified_call"}},
		{"call removed", judgment.Tier2, LanguageCPP, false, nil, 1, nil},
		{"still removed", judgment.Tier2, LanguageCPP, false, nil, 0, nil},
		{"back again", judgment.Tier2, LanguageCPP, false, []string{"chained_member"}, 1, []string{"chained_member"}},
		{"reached", judgment.Tier2, LanguageCPP, true, nil, 1, nil},
		{"unresolved after a verdict", judgment.Tier2, LanguageCPP, false, []string{"unqualified_call"}, 0, nil},
	} {
		partial = strings.HasPrefix(step.name, "partial")
		if n := scan(step.tier, step.language, step.reached, step.reasons...); n != step.minted {
			t.Fatalf("%s: minted %d, want %d", step.name, n, step.minted)
		}
		if got := judgment.UnresolvedReachability(rec.js)["f"]; !reflect.DeepEqual(got, step.want) {
			t.Fatalf("%s: reasons = %v, want %v", step.name, got, step.want)
		}
	}
	for _, j := range rec.js {
		if c := j.Claim.(judgment.ReachabilityClaim); c.Reachable == judgment.NotReachable || c.SuppressesFinding() {
			t.Fatalf("raise-only recorded a negative: %+v", c)
		}
	}
	if !strings.Contains(rec.rationales[0], "undecided") || strings.Contains(rec.rationales[0], "no entrypoint") {
		t.Fatalf("rationale = %q", rec.rationales[0])
	}
}

// A proposal that nobody confirmed is no verdict, so it must not hide the reason.
func TestUnconfirmedProposalDoesNotHideTheReason(t *testing.T) {
	rec := &storingRecorder{}
	if _, err := rec.Propose(context.Background(), "agent:s1", "eng", judgment.CapReachability, judgment.SubjectFinding, "f",
		judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier1_5, Confidence: 80}); err != nil {
		t.Fatal(err)
	}
	a := fakeAnalyzer{res: []reachability.Result{{Symbol: "close", BlindConstructs: []string{"cpp:unresolved_reference:chained_member"}}}}
	c := tierCoord(t, judgment.Tier2, a, rec).WithRaiseOnly()
	if n, err := c.Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"close"}}}); err != nil || n != 1 {
		t.Fatalf("minted %d, err %v", n, err)
	}
	if actions := c.audit.(*fakeAudit).actions; slices.Contains(actions, "judgment.superseded") {
		t.Fatalf("an undecided judgment supersedes no proposal: %v", actions)
	}
}

// The undecided claim has the higher tier here, and a repeated scan must still see the verdict below it.
func TestUndecidedDoesNotHideAVerdictFromTheNextScan(t *testing.T) {
	rec := &storingRecorder{}
	record := func(tier judgment.ReachabilityTier, r reachability.Result) int {
		t.Helper()
		n, err := tierCoord(t, tier, fakeAnalyzer{res: []reachability.Result{r}}, rec).WithRaiseOnly().Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"close"}}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	undecided := reachability.Result{Symbol: "close", BlindConstructs: []string{"cpp:unresolved_reference:chained_member"}}
	reached := reachability.Result{Symbol: "close", Reachable: true, Path: []string{"main"}}
	if a, b, c := record(judgment.Tier2, undecided), record(judgment.Tier1, reached), record(judgment.Tier1, reached); a != 1 || b != 1 || c != 0 {
		t.Fatalf("minted %d, %d and %d, want 1, 1 and 0", a, b, c)
	}
	// Another analyzer can record its undecided result after the verdict.
	later := rec.js[0]
	later.ID, later.ProposedBy = "later", "agent:s1"
	rec.js = append(rec.js, later)
	if n := record(judgment.Tier1, reached); n != 0 {
		t.Fatalf("minted %d after a later undecided result, want 0", n)
	}
}

type observationTestLock struct {
	held    chan struct{}
	blocked chan struct{}
}

func (l observationTestLock) TryLock(ctx context.Context, key string) (func(), bool, error) {
	select {
	case l.held <- struct{}{}:
		return func() { <-l.held }, true, nil
	default:
		select {
		case l.blocked <- struct{}{}:
		default:
		}
		return nil, false, nil
	}
}

func TestObservationWaitsBeforeReadingPriorReasons(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	l := observationTestLock{held: make(chan struct{}, 1), blocked: make(chan struct{}, 1)}
	rec := &storingRecorder{}
	run := func(reason string, complete bool) error {
		result := reachability.Result{Symbol: "x"}
		if reason != "" {
			result.BlindConstructs = []string{judgment.UnresolvedReferenceLabel("cpp", reason)}
		}
		c, err := NewCoordinatorForLanguage(fakeAnalyzer{res: []reachability.Result{result}, complete: complete}, rec, &fakeAudit{}, fakeClock{}, judgment.Tier2, LanguageCPP)
		if err != nil {
			return err
		}
		_, err = c.WithRaiseOnly().WithObservationLock(l).Record(ctx, "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"x"}}})
		return err
	}
	l.held <- struct{}{}
	done := make(chan error, 1)
	go func() { done <- run("chained_member", false) }()
	select {
	case <-l.blocked:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	<-l.held
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := run("unqualified_call", false); err != nil {
		t.Fatal(err)
	}
	if got := judgment.UnresolvedReachability(rec.js)["f"]; len(got) != 2 {
		t.Fatalf("missing observations: %v", got)
	}
	if err := run("", true); err != nil {
		t.Fatal(err)
	}
	if got := judgment.UnresolvedReachability(rec.js)["f"]; len(got) != 0 {
		t.Fatalf("stale reasons: %v", got)
	}
}

// Which undecided judgment counts is decided by age. A proposal from before the last one is not confirmed late.
func TestAnOldUnconfirmedReasonIsProposedAgain(t *testing.T) {
	f := newPriorFixture(t)
	scan := func(reason string) {
		t.Helper()
		result := reachability.Result{Symbol: "close", BlindConstructs: []string{judgment.UnresolvedReferenceLabel("cpp", reason)}}
		c, err := NewCoordinatorForLanguage(fakeAnalyzer{res: []reachability.Result{result}, complete: true}, f.judgments, f.audit, fakeClock{}, judgment.Tier2, LanguageCPP)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.WithRaiseOnly().Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"close"}}})
		if (err != nil) != f.sealer.fail {
			t.Fatalf("scan with reason %s: %v", reason, err)
		}
	}
	f.sealer.fail = true
	scan("chained_member")
	scan("chained_member")
	if n := len(f.list()); n != 1 {
		t.Fatalf("%d judgments, want one proposal however often its confirmation fails", n)
	}
	f.sealer.fail = false
	for _, reason := range []string{"unqualified_call", "chained_member", "chained_member"} {
		scan(reason)
		if got := judgment.UnresolvedReachability(f.list())["f"]; !slices.Equal(got, []string{reason}) {
			t.Fatalf("reasons = %v, want %s", got, reason)
		}
	}
	if n := len(f.list()); n != 3 {
		t.Fatalf("%d judgments, want 3", n)
	}
}
