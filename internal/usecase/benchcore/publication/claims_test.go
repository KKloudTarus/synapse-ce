package publication

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

// comparable returns a closable manifest with a perfect engine and one that misses half the positives,
// their comparison, and the artefacts with the comparison supplied.
func comparable(t *testing.T) (benchcore.ClosureManifest, artefactSet, benchcore.Comparison) {
	t.Helper()
	m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
	acme := buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect())
	beta := buildReport(t, m, fixtureProfile, "beta", "run-b", missesHalf())
	c := compareOK(t, m, benchcore.ComparisonRequest{Mode: benchcore.ModeMultiEngine, ProfileID: fixtureProfile, Engines: []string{"acme-scan", "beta"}, Reports: []benchcore.Report{acme, beta}})
	a := truthArtefact(t)
	a[reportPath("acme")] = asJSON(t, acme)
	a[reportPath("beta")] = asJSON(t, beta)
	a[DirComparisons+"/multi.json"] = asJSON(t, c)
	return m, a, c
}

// TestAVerifiedComparisonSupportsItsClaim: a complete comparison under the profile's plan, reproduced by
// the closure evaluation, supports the superiority claim the core decided, and only that one.
func TestAVerifiedComparisonSupportsItsClaim(t *testing.T) {
	m, a, c := comparable(t)
	ev := evaluateOK(t, m, a)
	if ev.Report.Closure != ClosureClosed || len(ev.Comparisons) != 1 {
		t.Fatalf("closure %s %v comparisons %d", ev.Report.Closure, ev.Report.Reasons, len(ev.Comparisons))
	}
	status := ev.Report.Comparisons[0]
	if !status.Verified || status.ID != c.ID {
		t.Fatalf("status %+v", status)
	}
	claimed := 0
	for _, cl := range status.Claims {
		if !cl.Claimed {
			continue
		}
		claimed++
		if cl.Decision != benchcore.DecisionSuperior || cl.Endpoint != benchcore.EndpointRecall || cl.Favors != "engine-1" ||
			!strings.HasPrefix(cl.Text, "engine-1 is superior to engine-2 on file-rule-line end-to-end recall") {
			t.Fatalf("claim %+v", cl)
		}
	}
	if claimed != 1 {
		t.Fatalf("%d claims: %+v", claimed, status.Claims)
	}
	if doc := ClaimsDocument(ev); !strings.Contains(doc, "engine-1 is superior to engine-2") || !strings.Contains(doc, NoMarketClaim) {
		t.Fatalf("claims document:\n%s", doc)
	}
}

// TestAnEditedComparisonIsNeverClaimed: a comparison whose decision was edited, or whose report was not
// supplied, is not reproduced, states no claim and blocks closure.
func TestAnEditedComparisonIsNeverClaimed(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, a artefactSet, c benchcore.Comparison)
		want string
	}{
		{"edited decision", func(t *testing.T, a artefactSet, c benchcore.Comparison) {
			for i := range c.Differences {
				if c.Differences[i].Endpoint == benchcore.EndpointPrecision {
					c.Differences[i].Decision, c.Differences[i].Favors = benchcore.DecisionSuperior, "beta"
				}
			}
			a[DirComparisons+"/multi.json"] = asJSON(t, c)
		}, "not the supplied document"},
		{"report not supplied", func(t *testing.T, a artefactSet, _ benchcore.Comparison) {
			delete(a, reportPath("beta"))
		}, "was not supplied as a valid report"},
		{"truth not supplied", func(t *testing.T, a artefactSet, _ benchcore.Comparison) {
			delete(a, DirTruth+"/truth.json")
		}, "no truth set for profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, a, c := comparable(t)
			c.Differences = append([]benchcore.Difference(nil), c.Differences...)
			tc.edit(t, a, c)
			ev := evaluateOK(t, m, a)
			if ev.Report.Closure != ClosureBlocked || len(ev.Comparisons) != 0 {
				t.Fatalf("closure %s comparisons %d", ev.Report.Closure, len(ev.Comparisons))
			}
			status := ev.Report.Comparisons[0]
			if status.Verified || !hasReason(status.Reasons, tc.want) {
				t.Fatalf("status %+v", status)
			}
			if len(status.Claims) != 1 || status.Claims[0].Claimed || !strings.HasPrefix(status.Claims[0].Text, "No comparative claim: the core could not reproduce") {
				t.Fatalf("claims %+v", status.Claims)
			}
		})
	}
}

// TestAComparisonMustUseTheClosureRuns: a multi-engine comparison over a further run of an enrolled
// engine, or a regression whose candidate is not the closure run, is not reproduced and claims nothing,
// so a run cannot be chosen for a comparison after its result is known.
func TestAComparisonMustUseTheClosureRuns(t *testing.T) {
	m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
	closureRun := buildReport(t, m, fixtureProfile, "acme-scan", "run-a1", missesHalf())
	better := buildReport(t, m, fixtureProfile, "acme-scan", "run-a2", perfect())
	beta := buildReport(t, m, fixtureProfile, "beta", "run-b", missesHalf())
	for _, tc := range []struct {
		name string
		c    benchcore.Comparison
		want string
	}{
		{"multi-engine over a further run", compareOK(t, m, benchcore.ComparisonRequest{Mode: benchcore.ModeMultiEngine, ProfileID: fixtureProfile,
			Engines: []string{"acme-scan", "beta"}, Reports: []benchcore.Report{better, beta}}), "is not its engine's closure run"},
		{"regression with a further run as candidate", compareOK(t, m, benchcore.ComparisonRequest{Mode: benchcore.ModeRegression, ProfileID: fixtureProfile,
			Baseline: &closureRun, Candidate: &better}), "the regression baseline is the engine's closure run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := truthArtefact(t)
			a[reportPath("acme")] = asJSON(t, closureRun)
			a[reportPath("beta")] = asJSON(t, beta)
			a[DirComparisonInputs+"/acme-best.json"] = asJSON(t, better)
			a[DirComparisons+"/c.json"] = asJSON(t, tc.c)
			ev := evaluateOK(t, m, a)
			status := ev.Report.Comparisons[0]
			if ev.Report.Closure != ClosureBlocked || status.Verified || !hasReason(status.Reasons, tc.want) {
				t.Fatalf("closure %s status %+v", ev.Report.Closure, status)
			}
			for _, cl := range status.Claims {
				if cl.Claimed {
					t.Fatalf("a claim over a further run: %+v", cl)
				}
			}
		})
	}
}

// TestARegressionInputMustBeUsed: a baseline run supplied as a comparison input is published when a
// verified regression uses it; an input no comparison uses blocks closure.
func TestARegressionInputMustBeUsed(t *testing.T) {
	m, a := closable(t)
	baseline := buildReport(t, m, fixtureProfile, "acme-scan", "run-a-previous", missesOne())
	candidate, err := benchcore.DecodeReport(strings.NewReader(string(a[reportPath("acme")])))
	if err != nil {
		t.Fatal(err)
	}
	a[DirComparisonInputs+"/acme-previous.json"] = asJSON(t, baseline)
	unused := artefactSet{}
	for k, v := range a {
		unused[k] = v
	}
	if ev := evaluateOK(t, m, unused); ev.Report.Closure != ClosureBlocked || !hasReason(ev.Report.Reasons, "no verified comparison uses") {
		t.Fatalf("unused input: %s %v", ev.Report.Closure, ev.Report.Reasons)
	}
	c := compareOK(t, m, benchcore.ComparisonRequest{Mode: benchcore.ModeRegression, ProfileID: fixtureProfile, Baseline: &baseline, Candidate: &candidate})
	a[DirComparisons+"/regression.json"] = asJSON(t, c)
	ev := evaluateOK(t, m, a)
	if ev.Report.Closure != ClosureClosed || len(ev.Inputs) != 1 || ev.Inputs[0].Report.ID != baseline.ID {
		t.Fatalf("closure %s %v inputs %d", ev.Report.Closure, ev.Report.Reasons, len(ev.Inputs))
	}
	if !ev.Report.Comparisons[0].Verified {
		t.Fatalf("regression %+v", ev.Report.Comparisons[0])
	}
}

// TestClaimsGuard: a claim needs a verified, complete comparison under a plan, and a claim decision with
// its interval and favored side.
func TestClaimsGuard(t *testing.T) {
	m, _, c := comparable(t)
	names := NeutralNames(m)
	claimedCount := func(cs []Claim) int {
		n := 0
		for _, cl := range cs {
			if cl.Claimed {
				n++
			}
		}
		return n
	}
	for _, tc := range []struct {
		name     string
		verified bool
		edit     func(*benchcore.Comparison)
		claims   int
		text     string
	}{
		{"verified and complete", true, func(*benchcore.Comparison) {}, 1, "is superior to"},
		{"not verified", false, func(*benchcore.Comparison) {}, 0, "could not reproduce"},
		{"incomplete", true, func(c *benchcore.Comparison) {
			c.Status, c.Reasons = benchcore.ComparisonIncomplete, []string{"participant beta is missing"}
		}, 0, "the comparison is incomplete (participant engine-2 is missing)"},
		{"incomparable", true, func(c *benchcore.Comparison) { c.Status = benchcore.ComparisonIncomparable }, 0, "the comparison is incomparable"},
		{"no plan", true, func(c *benchcore.Comparison) { c.Plan = nil }, 0, "preregisters no comparison plan"},
		{"claim without an interval", true, func(c *benchcore.Comparison) {
			for i := range c.Differences {
				c.Differences[i].Lower = nil
			}
		}, 0, "no difference cleared"},
		{"claim favoring nobody", true, func(c *benchcore.Comparison) {
			for i := range c.Differences {
				c.Differences[i].Favors = "stranger"
			}
		}, 0, "no difference cleared"},
		{"inconclusive only", true, func(c *benchcore.Comparison) {
			for i := range c.Differences {
				c.Differences[i].Decision = benchcore.DecisionInconclusive
			}
		}, 0, "2 inconclusive"},
		{"no differences", true, func(c *benchcore.Comparison) { c.Differences = nil }, 0, "has no difference"},
		{"equivalence", true, func(c *benchcore.Comparison) {
			for i := range c.Differences {
				c.Differences[i].Decision, c.Differences[i].Favors = benchcore.DecisionEquivalent, ""
			}
		}, 2, "are equivalent on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited := c
			edited.Differences = append([]benchcore.Difference(nil), c.Differences...)
			tc.edit(&edited)
			cs := Claims(edited, tc.verified, names)
			if claimedCount(cs) != tc.claims {
				t.Fatalf("%d claims, want %d: %+v", claimedCount(cs), tc.claims, cs)
			}
			joined := ""
			for _, cl := range cs {
				joined += cl.Text + "\n"
				if err := names.Check(cl.Text); err != nil {
					t.Fatalf("claim text names an engine: %v", err)
				}
			}
			if !strings.Contains(joined, tc.text) {
				t.Fatalf("claims %q lack %q", joined, tc.text)
			}
			if tc.claims == 0 && (len(cs) != 1 || !strings.HasPrefix(cs[0].Text, "No comparative claim: ")) {
				t.Fatalf("an unclaimed comparison must state exactly one reason: %+v", cs)
			}
		})
	}
}
