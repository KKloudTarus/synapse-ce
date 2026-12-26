package reachproof

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// failingSealer stops a confirmation, the way a store error does. The proposal before it is stored.
type failingSealer struct {
	cancelOnVerdict context.CancelFunc
	fail            bool
	about           string // fail only for a verdict that holds this text
}

func (s *failingSealer) Seal(_ context.Context, engagementID shared.ID, kind string, content []byte, by string) (evidence.Evidence, error) {
	if kind == analysis.VerdictEvidenceKind && s.cancelOnVerdict != nil {
		s.cancelOnVerdict()
	}
	if s.fail && kind == analysis.VerdictEvidenceKind && strings.Contains(string(content), s.about) {
		return evidence.Evidence{}, errors.New("evidence store is down")
	}
	return evidence.Evidence{ID: "ev", EngagementID: engagementID, Kind: kind, CreatedBy: by}, nil
}

type priorAudit struct{ entries []ports.AuditEntry }

func (a *priorAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.entries = append(a.entries, e)
	return nil
}
func (a *priorAudit) RecordOnce(ctx context.Context, e ports.AuditEntry) error {
	return a.Record(ctx, e)
}

// superseded lists the judgments that the audit log names as superseded.
func (a *priorAudit) superseded() (ids []string) {
	for _, e := range a.entries {
		if e.Action == "judgment.superseded" {
			ids = append(ids, e.Metadata["superseded_id"])
		}
	}
	return ids
}

type countingIDs struct{ n int }

func (g *countingIDs) NewID() shared.ID {
	g.n++
	return shared.ID(fmt.Sprintf("j%d", g.n))
}

type priorFixture struct {
	t         *testing.T
	judgments *analysis.Service
	audit     *priorAudit
	sealer    *failingSealer
}

func newPriorFixture(t *testing.T) priorFixture {
	t.Helper()
	f := priorFixture{t: t, audit: &priorAudit{}, sealer: &failingSealer{}}
	var err error
	if f.judgments, err = analysis.NewService(memory.NewJudgmentStore(), f.sealer, f.audit, fakeClock{}, &countingIDs{}); err != nil {
		t.Fatal(err)
	}
	return f
}

// propose stores what an agent claims about the finding. A score of 0 leaves it unconfirmed.
func (f priorFixture) propose(claim judgment.ReachabilityClaim, score int) judgment.Judgment {
	f.t.Helper()
	ctx := context.Background()
	j, err := f.judgments.Propose(ctx, "agent:s1", "eng", judgment.CapReachability, judgment.SubjectFinding, "f", claim)
	if err != nil {
		f.t.Fatal(err)
	}
	if score > 0 {
		if j, err = f.judgments.Verify(ctx, "reviewer", "eng", j.ID, score, "checked by hand", j.Version); err != nil {
			f.t.Fatal(err)
		}
	}
	return j
}

// scans are the two ways in which a scan records a proven result.
var scans = map[string]func(f priorFixture) (int, error){
	"analyzer": func(f priorFixture) (int, error) {
		c, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: true, Path: []string{"app.main", "dep.vuln"}}}}, f.judgments, f.audit, fakeClock{})
		if err != nil {
			f.t.Fatal(err)
		}
		return c.Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"dep.vuln"}}})
	},
	"jvm verdicts": func(f priorFixture) (int, error) {
		c, err := NewJVMVerdictCoordinator(f.judgments, f.audit, fakeClock{})
		if err != nil {
			f.t.Fatal(err)
		}
		return c.RecordVerdicts(context.Background(), "eng", []ports.JVMReachabilityVerdict{{FindingID: "f", Reachable: true}})
	},
}

func (f priorFixture) list() []judgment.Judgment {
	f.t.Helper()
	js, err := f.judgments.List(context.Background(), "eng")
	if err != nil {
		f.t.Fatal(err)
	}
	return js
}

func (f priorFixture) requireScan(name string, want int) {
	f.t.Helper()
	if n, err := scans[name](f); err != nil || n != want {
		f.t.Fatalf("scan recorded %d, %v, want %d", n, err, want)
	}
	if got := judgment.WinningReachabilityClaims(f.list())["f"]; got.Reachable != judgment.Reachable {
		f.t.Fatalf("the finding has no confirmed reachability: %+v", got)
	}
}

func TestAnUnconfirmedClaimDoesNotHoldBackAProvenResult(t *testing.T) {
	for scan := range scans {
		for _, tier := range []judgment.ReachabilityTier{judgment.Tier0, judgment.Tier1, judgment.Tier1_5, judgment.Tier2} {
			for _, state := range []judgment.ReachabilityState{judgment.Reachable, judgment.NotReachable, judgment.ReachUnknown} {
				for name, score := range map[string]int{"proposed": 0, "refuted": 1} {
					t.Run(scan+"/"+string(tier)+"/"+string(state)+"/"+name, func(t *testing.T) {
						f := newPriorFixture(t)
						prior := f.propose(judgment.ReachabilityClaim{Reachable: state, Tier: tier, Confidence: 100, EntrypointsPresent: true}, score)
						if prior.Publishable() || string(prior.State) != name {
							t.Fatalf("prior state = %s", prior.State)
						}
						f.requireScan(scan, 1)
						if got := f.audit.superseded(); len(got) != 0 {
							t.Fatalf("the audit log names %v as superseded, but nobody confirmed it", got)
						}
						f.requireScan(scan, 0)
					})
				}
			}
		}
	}
}

func TestAFailedConfirmationIsRecordedAgainByTheNextScan(t *testing.T) {
	for scan := range scans {
		t.Run(scan, func(t *testing.T) {
			f := newPriorFixture(t)
			f.sealer.fail = true
			for range 3 {
				if n, err := scans[scan](f); err == nil || n != 0 {
					t.Fatalf("scan recorded %d, %v, want an error", n, err)
				}
				if js := f.list(); len(js) != 1 || js[0].State != judgment.StateProposed {
					t.Fatalf("judgments = %+v, want one proposal however often its confirmation fails", js)
				}
			}
			f.sealer.fail = false
			f.requireScan(scan, 1)
			f.requireScan(scan, 0)
			if js := f.list(); len(js) != 1 {
				t.Fatalf("%d judgments, want the first proposal confirmed", len(js))
			}
			if got := f.audit.superseded(); len(got) != 0 {
				t.Fatalf("the audit log names %v as superseded", got)
			}
		})
	}
}

func TestAConfirmedClaimGivesWayOnlyToAStrongerOne(t *testing.T) {
	for _, tc := range []struct {
		scan   string
		tier   judgment.ReachabilityTier
		minted int
	}{
		{"analyzer", judgment.Tier1, 1}, {"analyzer", judgment.Tier2, 0},
		{"jvm verdicts", judgment.Tier1, 1}, {"jvm verdicts", judgment.Tier2, 0},
	} {
		t.Run(tc.scan+"/"+string(tc.tier), func(t *testing.T) {
			f := newPriorFixture(t)
			confirmed := f.propose(judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: tc.tier, Confidence: 100}, 95)
			// A later proposal of a higher tier does not hide the confirmed claim.
			f.propose(judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: judgment.Tier2, Confidence: 100, EntrypointsPresent: true}, 0)
			f.requireScan(tc.scan, tc.minted)
			var want []string
			if tc.minted > 0 {
				want = []string{confirmed.ID.String()}
			}
			if got := f.audit.superseded(); !slices.Equal(got, want) {
				t.Fatalf("superseded = %v, want %v", got, want)
			}
		})
	}
}

// The code starts to call the function: the new result replaces the old one once, not in every scan.
func TestAResultThatChangesIsRecordedOnce(t *testing.T) {
	ctx := context.Background()
	scan := map[string]func(f priorFixture, reachable bool) (int, error){
		"analyzer": func(f priorFixture, reachable bool) (int, error) {
			c, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: reachable}}}, f.judgments, f.audit, fakeClock{})
			if err != nil {
				f.t.Fatal(err)
			}
			return c.Record(ctx, "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"dep.vuln"}}})
		},
		"jvm verdicts": func(f priorFixture, reachable bool) (int, error) {
			c, err := NewJVMVerdictCoordinator(f.judgments, f.audit, fakeClock{})
			if err != nil {
				f.t.Fatal(err)
			}
			return c.RecordVerdicts(ctx, "eng", []ports.JVMReachabilityVerdict{{FindingID: "f", Reachable: reachable}})
		},
	}
	for name, record := range scan {
		t.Run(name, func(t *testing.T) {
			f := newPriorFixture(t)
			for i, step := range []struct {
				reachable bool
				minted    int
			}{{false, 1}, {false, 0}, {true, 1}, {true, 0}, {true, 0}} {
				if n, err := record(f, step.reachable); err != nil || n != step.minted {
					t.Fatalf("scan %d recorded %d, %v, want %d", i+1, n, err, step.minted)
				}
			}
			if got, want := f.audit.superseded(), []string{f.list()[0].ID.String()}; !slices.Equal(got, want) {
				t.Fatalf("superseded = %v, want %v", got, want)
			}
		})
	}
}

func TestAFindingThatCannotBeConfirmedDoesNotHoldBackTheOthers(t *testing.T) {
	ctx := context.Background()
	f := newPriorFixture(t)
	f.sealer.fail, f.sealer.about = true, "app.broken"
	results := []reachability.Result{
		{Symbol: "a", Reachable: true, Path: []string{"app.broken", "a"}},
		{Symbol: "b", Reachable: true, Path: []string{"app.main", "b"}},
	}
	c, err := NewCoordinator(fakeAnalyzer{res: results}, f.judgments, f.audit, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	subjects := []ports.ReachabilitySubject{{FindingID: "fa", Symbols: []string{"a"}}, {FindingID: "fb", Symbols: []string{"b"}}}
	for i, want := range []int{1, 0, 0} {
		if n, err := c.Record(ctx, "eng", "/src", subjects); n != want || err == nil || !strings.Contains(err.Error(), "evidence store is down") {
			t.Fatalf("scan %d recorded %d, %v, want %d and the failure", i+1, n, err, want)
		}
	}
	if winners := judgment.WinningReachabilityClaims(f.list()); winners["fb"].Reachable != judgment.Reachable || len(f.list()) != 2 {
		t.Fatalf("judgments = %+v", f.list())
	}

	// A cancelled scan stops instead of failing once per finding.
	f = newPriorFixture(t)
	f.sealer.fail = true
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if c, err = NewCoordinator(fakeAnalyzer{res: results}, f.judgments, f.audit, fakeClock{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Record(cancelled, "eng", "/src", subjects); err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("a cancelled scan went on to the next finding: %v", err)
	}
}

func TestCancellationDuringConfirmationStopsTheBatch(t *testing.T) {
	for _, scan := range []string{"analyzer", "jvm verdicts"} {
		t.Run(scan, func(t *testing.T) {
			f := newPriorFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.sealer.cancelOnVerdict = cancel
			var err error
			if scan == "analyzer" {
				c, e := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "x", Reachable: true}}}, f.judgments, f.audit, fakeClock{})
				if e != nil {
					t.Fatal(e)
				}
				_, err = c.Record(ctx, "eng", "/src", []ports.ReachabilitySubject{{FindingID: "a", Symbols: []string{"x"}}, {FindingID: "b", Symbols: []string{"x"}}})
			} else {
				c, e := NewJVMVerdictCoordinator(f.judgments, f.audit, fakeClock{})
				if e != nil {
					t.Fatal(e)
				}
				_, err = c.RecordVerdicts(ctx, "eng", []ports.JVMReachabilityVerdict{{FindingID: "a", Reachable: true}, {FindingID: "b", Reachable: true}})
			}
			if !errors.Is(err, context.Canceled) || len(f.list()) != 1 {
				t.Fatalf("cancel during first confirmation: %v, got %d proposals", err, len(f.list()))
			}
		})
	}
}

// A confirmed row below the evidence bar proves nothing. No current code writes one.
func TestAClaimBelowTheEvidenceBarIsNoProof(t *testing.T) {
	rec := &storingRecorder{}
	j, err := rec.Propose(context.Background(), "agent:s1", "eng", judgment.CapReachability, judgment.SubjectFinding, "f", judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier2, Confidence: 50})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Verify(context.Background(), "reviewer", "eng", j.ID, 50, "", j.Version); err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: true}}}, rec, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"dep.vuln"}}}); err != nil || n != 1 {
		t.Fatalf("recorded %d, %v, want 1", n, err)
	}
}

func TestTheProofTextIsValidUTF8(t *testing.T) {
	rec := &storingRecorder{}
	c, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "x", Reachable: true, Path: []string{"src/caf\xe9.js", "x"}}}}, rec, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Record(context.Background(), "eng", "/src", []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"x"}}}); err != nil {
		t.Fatal(err)
	}
	if len(rec.rationales) != 1 || !utf8.ValidString(rec.rationales[0]) || !strings.Contains(rec.rationales[0], "src/caf\uFFFD.js") {
		t.Fatalf("rationales = %q", rec.rationales)
	}
}
