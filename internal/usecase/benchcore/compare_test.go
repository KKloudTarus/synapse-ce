package benchcore

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// oneFalseReport reports every positive and one negative per subject: recall 1, precision 0.8, which
// still passes the fixture's 0.8 floor.
func oneFalseReport() behavior {
	return behavior{found: func(int, int) bool { return true }, falseReports: func(int) int { return 1 }}
}

// decisions maps participant/reference/endpoint to the decision and, after a colon, the side it favors.
func decisions(c Comparison) map[string]string {
	out := map[string]string{}
	for _, d := range c.Differences {
		v := d.Decision
		if d.Favors != "" {
			v += ":" + d.Favors
		}
		out[d.Participant+"/"+d.Reference+"/"+d.Endpoint] = v
	}
	return out
}

func compareOK(t *testing.T, m ClosureManifest, req ComparisonRequest) Comparison {
	t.Helper()
	if req.Truth.SchemaVersion == "" {
		req.Truth = evalTruth()
	}
	c, err := Compare(m, req)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func threeEngines(t *testing.T) (ClosureManifest, []Report) {
	t.Helper()
	m := evalManifest(t, "alpha", "beta", "gamma")
	return m, []Report{
		evalReport(t, m, "alpha", perfect()),
		evalReport(t, m, "beta", missesFirstPositive()),
		evalReport(t, m, "gamma", oneFalseReport()),
	}
}

// TestMultiEngineDecisions: alpha is perfect, beta misses a quarter of the positives and fails the recall
// floor, gamma reports one false positive per subject and passes. A claim is made only where the
// interval clears the margin and the favored engine passes the absolute criteria.
func TestMultiEngineDecisions(t *testing.T) {
	m, reports := threeEngines(t)
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta", "gamma"}, Reports: reports})
	if c.Status != ComparisonComplete || c.Method.Tests != 6 || c.Method.Seed != 1640 || c.Method.Resamples != 5000 {
		t.Fatalf("status %s method %+v", c.Status, c.Method)
	}
	want := map[string]string{
		"alpha/beta/recall": DecisionSuperior + ":alpha",
		// Equal precision would be equivalence, a claim about both sides, and beta fails its recall floor.
		"alpha/beta/precision":  DecisionWithheld,
		"alpha/gamma/recall":    DecisionEquivalent,
		"alpha/gamma/precision": DecisionSuperior + ":alpha",
		"beta/gamma/recall":     DecisionSuperior + ":gamma",
		// beta's precision is higher than gamma's, but beta fails its recall floor: no relative result
		// substitutes for the absolute criteria.
		"beta/gamma/precision": DecisionWithheld,
	}
	got := decisions(c)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
	for _, d := range c.Differences {
		if d.Participant == "beta" && d.Endpoint == EndpointPrecision && !strings.Contains(strings.Join(d.Reasons, " "), "absolute criteria") {
			t.Errorf("withheld claim gives no reason: %+v", d)
		}
	}
}

// TestNoWinnerWhenEveryParticipantFailsTheCriteria: when both engines fail the absolute floor, a clear
// interval still yields no claim in either direction.
func TestNoWinnerWhenEveryParticipantFailsTheCriteria(t *testing.T) {
	m := evalManifest(t, "alpha", "beta")
	m.Profiles[0].Thresholds.MinimumRecall = 0.99
	worse := behavior{found: func(_, p int) bool { return p > 1 }, falseReports: func(int) int { return 0 }}
	reports := []Report{evalReport(t, m, "alpha", missesFirstPositive()), evalReport(t, m, "beta", worse)}
	for _, r := range reports {
		if r.Assessment.Grade != GradeFail || r.Scorecard.Validity.Status != "valid" {
			t.Fatalf("%s: grade %s validity %s", r.Scorecard.Engine.EngineID, r.Assessment.Grade, r.Scorecard.Validity.Status)
		}
	}
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: reports})
	for _, d := range c.Differences {
		if d.Decision == DecisionSuperior || d.Decision == DecisionNoninferior || d.Decision == DecisionEquivalent || d.Favors != "" {
			t.Fatalf("a claim was made between two failing engines: %+v", d)
		}
	}
	if got := decisions(c)["alpha/beta/recall"]; got != DecisionWithheld {
		t.Fatalf("alpha/beta recall = %s, want withheld", got)
	}
}

// TestMissingOrFailedParticipantMakesTheComparisonIncomplete: a requested participant without a usable
// report stays listed, the comparison is incomplete, and no difference carries a claim. The standalone
// reports are untouched by it.
func TestMissingOrFailedParticipantMakesTheComparisonIncomplete(t *testing.T) {
	m, reports := threeEngines(t)
	other := evalManifest(t, "alpha", "beta", "gamma")
	other.Revision = 7
	other.Supersedes = &Succession{Revision: 6, Digest: "sha256:x"}
	foreign := evalReport(t, other, "gamma", oneFalseReport())

	invalidManifest := evalManifest(t, "alpha", "beta", "gamma")
	invalidManifest.ControlSuites = append(invalidManifest.ControlSuites, ControlSuite{ID: "unknown-suite", Version: "1", WorkPackage: "D", FixtureDigest: "sha256:x", ExpectedOutcomeDigest: "sha256:y"})

	cases := []struct {
		name     string
		manifest ClosureManifest
		reports  []Report
		label    string
		status   string
	}{
		{"missing", m, reports[:2], "gamma", ParticipantMissing},
		{"bound to another manifest", m, []Report{reports[0], reports[1], foreign}, "gamma", ParticipantRejected},
		{"invalid measurement", invalidManifest, []Report{
			evalReport(t, invalidManifest, "alpha", perfect()), evalReport(t, invalidManifest, "beta", missesFirstPositive()), evalReport(t, invalidManifest, "gamma", oneFalseReport()),
		}, "alpha", ParticipantInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := compareOK(t, tc.manifest, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta", "gamma"}, Reports: tc.reports})
			if c.Status != ComparisonIncomplete || len(c.Participants) != 3 {
				t.Fatalf("status %s participants %d", c.Status, len(c.Participants))
			}
			found := false
			for _, p := range c.Participants {
				if p.Label == tc.label {
					found = p.Status == tc.status && len(p.Reasons) > 0
				}
			}
			if !found {
				t.Fatalf("participant %s is not listed as %s with a reason: %+v", tc.label, tc.status, c.Participants)
			}
			for _, d := range c.Differences {
				if d.Decision != DecisionWithheld {
					t.Fatalf("an incomplete comparison made a decision: %+v", d)
				}
			}
		})
	}
	// Comparator absence never blocks the standalone evaluation of the others.
	if err := ValidateReport(m, reports[0]); err != nil || reports[0].Assessment.Grade != GradePass {
		t.Fatalf("standalone report: %v grade %s", err, reports[0].Assessment.Grade)
	}
}

// TestSmallSuitesAndMissingPlansStayDescriptive: thin truth support, too few clusters, no preregistered
// plan, no published criteria and an undeclared track each leave every difference descriptive.
func TestSmallSuitesAndMissingPlansStayDescriptive(t *testing.T) {
	cases := map[string]func(*ClosureManifest){
		"support below the profile minimum": func(m *ClosureManifest) { m.Profiles[0].MinimumTruthSupport.Positives = 500 },
		"too few clusters":                  func(m *ClosureManifest) { m.Profiles[0].Comparison.MinimumClusters = evalSubjects + 1 },
		"no comparison plan":                func(m *ClosureManifest) { m.Profiles[0].Comparison = nil },
		"no published criteria":             func(m *ClosureManifest) { m.Profiles[0].Thresholds = Thresholds{} },
		"undeclared track": func(m *ClosureManifest) {
			for i := range m.Profiles[0].RequiredEnrollment {
				m.Profiles[0].RequiredEnrollment[i].Track = ""
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := evalManifest(t, "alpha", "beta")
			mutate(&m)
			reports := []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", missesFirstPositive())}
			c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: reports})
			if c.Status != ComparisonComplete || len(c.Differences) == 0 {
				t.Fatalf("status %s differences %d", c.Status, len(c.Differences))
			}
			for _, d := range c.Differences {
				if d.Decision != DecisionDescriptiveOnly || d.Lower != nil || len(d.Reasons) == 0 {
					t.Fatalf("difference %+v, want descriptive with a reason and no interval", d)
				}
				if d.Difference == nil {
					t.Fatalf("a descriptive difference still reports its point value: %+v", d)
				}
			}
		})
	}
}

// TestTracksAreNeverMixed: participants enrolled on different tracks are not compared.
func TestTracksAreNeverMixed(t *testing.T) {
	m := evalManifest(t, "alpha", "beta")
	m.Profiles[0].RequiredEnrollment[1].Track = "tuned"
	reports := []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", missesFirstPositive())}
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: reports})
	if c.Status != ComparisonIncomparable || !strings.Contains(strings.Join(c.Reasons, " "), "tuned") {
		t.Fatalf("status %s reasons %v", c.Status, c.Reasons)
	}
	for _, d := range c.Differences {
		if d.Decision != DecisionWithheld {
			t.Fatalf("difference across tracks: %+v", d)
		}
	}
}

// TestUncertainIntervalsAreInconclusive: two engines that each miss a positive on alternate subjects have
// equal recall, but the subject-level variation keeps the interval wider than the margin. An endpoint
// that some resample leaves undefined is inconclusive too.
func TestUncertainIntervalsAreInconclusive(t *testing.T) {
	m := evalManifest(t, "alpha", "beta")
	even := behavior{found: func(s, p int) bool { return !(s%2 == 0 && p == 0) }, falseReports: func(int) int { return 0 }}
	odd := behavior{found: func(s, p int) bool { return !(s%2 == 1 && p == 0) }, falseReports: func(int) int { return 0 }}
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"},
		Reports: []Report{evalReport(t, m, "alpha", even), evalReport(t, m, "beta", odd)}})
	for _, d := range c.Differences {
		if d.Endpoint != EndpointRecall {
			continue
		}
		if d.Decision != DecisionInconclusive || d.Difference == nil || *d.Difference != 0 || d.Lower == nil || *d.Lower >= -0.05 {
			t.Fatalf("recall difference %+v, want inconclusive around zero", d)
		}
	}

	// beta reports only on subject 0, so a resample without it has no precision for beta.
	sparse := behavior{found: func(s, _ int) bool { return s == 0 }, falseReports: func(int) int { return 0 }}
	c = compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"},
		Reports: []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", sparse)}})
	for _, d := range c.Differences {
		if d.Endpoint == EndpointPrecision && (d.Decision != DecisionInconclusive || d.UndefinedResamples == 0) {
			t.Fatalf("precision difference %+v, want inconclusive with undefined resamples", d)
		}
	}

	// beta reports nothing, so its precision is undefined on the full sample and no resample is drawn.
	silent := behavior{found: func(int, int) bool { return false }, falseReports: func(int) int { return 0 }}
	c = compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"},
		Reports: []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", silent)}})
	for _, d := range c.Differences {
		if d.Endpoint != EndpointPrecision {
			continue
		}
		if d.Decision != DecisionInconclusive || d.Difference != nil || d.UndefinedResamples != 0 || !strings.Contains(strings.Join(d.Reasons, " "), "full sample") {
			t.Fatalf("precision difference %+v, want inconclusive on the full sample", d)
		}
	}
}

// TestComparisonIsDeterministicAndOrderFree: the same reports in any order give the same bytes, and a
// renamed engine that reverses a pair's orientation reverses its difference and interval exactly.
func TestComparisonIsDeterministicAndOrderFree(t *testing.T) {
	m, reports := threeEngines(t)
	req := ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"gamma", "alpha", "beta"}, Reports: reports}
	first, err := benchmark.CanonicalJSON(compareOK(t, m, req))
	if err != nil {
		t.Fatal(err)
	}
	req.Reports = []Report{reports[2], reports[0], reports[1]}
	req.Engines = []string{"beta", "gamma", "alpha"}
	second, err := benchmark.CanonicalJSON(compareOK(t, m, req))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("reordering the requested engines or the reports changed the comparison bytes")
	}

	// An engine with varied behavior gives a non-degenerate interval, so the orientation check is not
	// trivially symmetric.
	varied := behavior{found: func(s, p int) bool { return (s*7+p)%5 != 0 }, falseReports: func(s int) int { return s % 2 }}
	mm := evalManifest(t, "alpha", "beta", "zeta")
	a, b, z := evalReport(t, mm, "alpha", perfect()), evalReport(t, mm, "beta", varied), evalReport(t, mm, "zeta", varied)
	ab := compareOK(t, mm, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: []Report{a, b}})
	az := compareOK(t, mm, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "zeta"}, Reports: []Report{a, z}})
	if len(ab.Differences) != 2 || len(az.Differences) != 2 {
		t.Fatalf("differences %d %d", len(ab.Differences), len(az.Differences))
	}
	for i := range ab.Differences {
		x, y := ab.Differences[i], az.Differences[i]
		if x.Lower == nil || y.Lower == nil || *x.Lower == *x.Upper {
			t.Fatalf("intervals %+v %+v", x, y)
		}
		if *x.Difference != *y.Difference || *x.Lower != *y.Lower || *x.Upper != *y.Upper {
			t.Fatalf("renaming beta to zeta changed the interval: %+v vs %+v", x, y)
		}
	}
	ba := compareOK(t, mm, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"beta", "zeta"}, Reports: []Report{b, z}})
	for _, d := range ba.Differences {
		if *d.Difference != 0 || *d.Lower != 0 || *d.Upper != 0 {
			t.Fatalf("identical observations under two names must differ by exactly zero: %+v", d)
		}
	}

	// The perfect engine named so it sorts after the other one: the pair's orientation flips, the
	// interval mirrors, and every decision and the side it favors stay the same.
	flipped := evalManifest(t, "beta", "zz")
	zz, bb := evalReport(t, flipped, "zz", perfect()), evalReport(t, flipped, "beta", varied)
	fz := compareOK(t, flipped, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"beta", "zz"}, Reports: []Report{zz, bb}})
	for i := range ab.Differences {
		x, y := ab.Differences[i], fz.Differences[i]
		if *x.Lower != -*y.Upper || *x.Upper != -*y.Lower {
			t.Fatalf("flipped interval [%v, %v] does not mirror [%v, %v]", *y.Lower, *y.Upper, *x.Lower, *x.Upper)
		}
		if x.Decision != y.Decision || x.Favors != "alpha" || y.Favors != "zz" {
			t.Fatalf("orientation changed a claim: %s for %s vs %s for %s", x.Decision, x.Favors, y.Decision, y.Favors)
		}
	}
}

// TestNoninferiorityIsSymmetric: an interval that clears the noninferiority margin on one side only
// gives the same claim, for the same engine, whichever way the pair is oriented.
func TestNoninferiorityIsSymmetric(t *testing.T) {
	// beta misses positive 0 on every fourth subject: recall 0.9375 against alpha's 1.
	quarter := behavior{found: func(s, p int) bool { return !(s%4 == 0 && p == 0) }, falseReports: func(int) int { return 0 }}
	for _, names := range [][2]string{{"alpha", "beta"}, {"zz", "beta"}} {
		m := evalManifest(t, names[0], names[1])
		m.Profiles[0].Comparison.SuperiorityMargin = 0.1
		perfectEngine, other := names[0], names[1]
		c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{perfectEngine, other},
			Reports: []Report{evalReport(t, m, perfectEngine, perfect()), evalReport(t, m, other, quarter)}})
		for _, d := range c.Differences {
			if d.Endpoint == EndpointRecall && (d.Decision != DecisionNoninferior || d.Favors != perfectEngine) {
				t.Fatalf("%v: recall %+v [%v, %v], want noninferior for %s", names, d, *d.Lower, *d.Upper, perfectEngine)
			}
		}
	}
}

// TestReportsAreHeldToTheFrozenTruth: a report whose subjects were renamed or split, or whose truth
// support was raised, can stay internally consistent once its ids are recomputed. The comparison holds
// it to the frozen truth, rejects it, and makes no claim.
func TestReportsAreHeldToTheFrozenTruth(t *testing.T) {
	m, reports := threeEngines(t)
	reid := func(r Report) Report {
		id, err := digestScorecard(r.Scorecard)
		if err != nil {
			t.Fatal(err)
		}
		r.Scorecard.ID = id
		if id, err = digestReport(r); err != nil {
			t.Fatal(err)
		}
		r.ID = id
		return r
	}
	cases := map[string]func(Report) Report{
		"renamed subjects": func(r Report) Report {
			r.Subjects = append([]SubjectCells(nil), r.Subjects...)
			for i := range r.Subjects {
				r.Subjects[i].SubjectID = "x" + r.Subjects[i].SubjectID
			}
			return reid(r)
		},
		"split subjects": func(r Report) Report {
			var split []SubjectCells
			for _, s := range r.Subjects {
				half := s
				half.Cells = []CellMetrics{{UnitKind: evalKind, EndToEnd: Counts{Denominator: 1, Positives: 1, TruePositives: 1}, AssessedOnly: Counts{Denominator: 1, Positives: 1, TruePositives: 1}}}
				rest := s
				rest.SubjectID = s.SubjectID + "-b"
				rest.Cells = append([]CellMetrics(nil), s.Cells...)
				for _, counts := range []*Counts{&rest.Cells[0].EndToEnd, &rest.Cells[0].AssessedOnly} {
					counts.Denominator--
					counts.Positives--
					counts.TruePositives--
				}
				split = append(split, half, rest)
			}
			r.Subjects = split
			return reid(r)
		},
		// The engine skipped ten subjects, so a lower negative count stays within what its own cells
		// allow; only the frozen truth shows it is wrong.
		"lowered support": func(Report) Report {
			skipped := perfect()
			skipped.skip = func(s int) bool { return s < 10 }
			r := evalReport(t, m, "alpha", skipped)
			r.Scorecard.TruthSupport = []KindSupport{{UnitKind: evalKind, Positives: evalSubjects * evalPositives, Negatives: evalSubjects*evalNegatives - 5}}
			r.Assessment = assess(m.Profiles[0], supportMap(r.Scorecard.TruthSupport), r.Scorecard)
			return reid(r)
		},
	}
	for name, forge := range cases {
		t.Run(name, func(t *testing.T) {
			forged := forge(reports[0])
			if name == "lowered support" {
				if err := ValidateReport(m, forged); err != nil {
					t.Fatalf("the lowered support must be internally consistent: %v", err)
				}
			}
			c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: []Report{forged, reports[1]}})
			if c.Status != ComparisonIncomplete || c.Participants[0].Status != ParticipantRejected {
				t.Fatalf("status %s, alpha %+v", c.Status, c.Participants[0])
			}
			for _, d := range c.Differences {
				if d.Decision != DecisionWithheld {
					t.Fatalf("a claim over a report the truth does not support: %+v", d)
				}
			}
		})
	}
	bad := evalTruth()
	bad.Units = bad.Units[1:]
	if _, err := Compare(m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: reports[:2], Truth: bad}); !errors.Is(err, ErrInvalidComparison) {
		t.Fatalf("a truth the profile did not freeze: %v", err)
	}
}

// TestEveryReasonIsKept: a missing participant and mixed tracks are both reported; incomplete takes
// precedence in the status.
func TestEveryReasonIsKept(t *testing.T) {
	m := evalManifest(t, "alpha", "beta", "gamma")
	m.Profiles[0].RequiredEnrollment[1].Track = "tuned"
	reports := []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", missesFirstPositive())}
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta", "gamma"}, Reports: reports})
	reasons := strings.Join(c.Reasons, " | ")
	if c.Status != ComparisonIncomplete || !strings.Contains(reasons, "gamma is missing") || !strings.Contains(reasons, "different tracks") {
		t.Fatalf("status %s reasons %v", c.Status, c.Reasons)
	}
}

// TestTooFewTailResamplesAreInconclusive: the Bonferroni split over six tests leaves 4 of 1000 resamples
// in each tail, too few to place a bound.
func TestTooFewTailResamplesAreInconclusive(t *testing.T) {
	m, _ := threeEngines(t)
	m.Profiles[0].Comparison.Resamples = 1000
	reports := []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", missesFirstPositive()), evalReport(t, m, "gamma", oneFalseReport())}
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta", "gamma"}, Reports: reports})
	for _, d := range c.Differences {
		if d.Decision != DecisionInconclusive || d.Lower != nil || !strings.Contains(strings.Join(d.Reasons, " "), "in each tail") {
			t.Fatalf("difference %+v, want inconclusive for too few tail resamples", d)
		}
	}
}

// TestRegressionComparesOneEngineAcrossVersions: candidate minus baseline for one enrolled engine; the
// reversed run is an inferior candidate; a missing run is incomplete; two engines are incomparable.
func TestRegressionComparesOneEngineAcrossVersions(t *testing.T) {
	m := evalManifest(t, "alpha", "beta")
	m.Profiles[0].Thresholds.MinimumRecall = 0.7
	old := evalReportRun(t, m, "alpha", "v1", missesFirstPositive())
	current := evalReportRun(t, m, "alpha", "v2", perfect())
	c := compareOK(t, m, ComparisonRequest{Mode: ModeRegression, ProfileID: evalProfile, Baseline: &old, Candidate: &current})
	if c.Status != ComparisonComplete || c.Method.Tests != 2 || decisions(c)["candidate/baseline/recall"] != DecisionSuperior+":candidate" {
		t.Fatalf("status %s decisions %v", c.Status, decisions(c))
	}
	c = compareOK(t, m, ComparisonRequest{Mode: ModeRegression, ProfileID: evalProfile, Baseline: &current, Candidate: &old})
	if decisions(c)["candidate/baseline/recall"] != DecisionSuperior+":baseline" {
		t.Fatalf("a regressed candidate: %v", decisions(c))
	}
	rerun := evalReportRun(t, m, "alpha", "v1-again", missesFirstPositive())
	c = compareOK(t, m, ComparisonRequest{Mode: ModeRegression, ProfileID: evalProfile, Baseline: &old, Candidate: &rerun})
	if c.Status != ComparisonIncomparable || !strings.Contains(strings.Join(c.Reasons, " "), "same observations") {
		t.Fatalf("the same observations as baseline and candidate: %s %v", c.Status, c.Reasons)
	}
	c = compareOK(t, m, ComparisonRequest{Mode: ModeRegression, ProfileID: evalProfile, Baseline: &old})
	if c.Status != ComparisonIncomplete || len(c.Differences) != 0 || c.Participants[1].Status != ParticipantMissing {
		t.Fatalf("missing candidate: %+v", c)
	}
	other := evalReport(t, m, "beta", perfect())
	c = compareOK(t, m, ComparisonRequest{Mode: ModeRegression, ProfileID: evalProfile, Baseline: &old, Candidate: &other})
	if c.Status != ComparisonIncomparable {
		t.Fatalf("two engines in a regression: %s", c.Status)
	}
	for _, d := range c.Differences {
		if d.Decision != DecisionWithheld {
			t.Fatalf("incomparable regression made a decision: %+v", d)
		}
	}
}

func TestCompareRefusesMalformedRequests(t *testing.T) {
	m, reports := threeEngines(t)
	cases := map[string]ComparisonRequest{
		"unknown mode":         {Mode: "ranking", ProfileID: evalProfile},
		"unknown profile":      {Mode: ModeMultiEngine, ProfileID: "nope", Engines: []string{"alpha", "beta"}},
		"one engine":           {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha"}},
		"duplicate engine":     {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "alpha"}},
		"unenrolled engine":    {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "delta"}},
		"unrequested report":   {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: reports},
		"two reports, one run": {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: []Report{reports[0], reports[0]}},
		"regression list":      {Mode: ModeRegression, ProfileID: evalProfile, Engines: []string{"alpha"}},
		"multi with baseline":  {Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Baseline: &reports[0]},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			req.Truth = evalTruth()
			if _, err := Compare(m, req); !errors.Is(err, ErrInvalidComparison) {
				t.Fatalf("Compare = %v, want ErrInvalidComparison", err)
			}
		})
	}
}

// TestBootstrapIntervalIsPinnedToItsSeed pins the interval a recorded seed produces, so a change to the
// generator, the resampling, the quantile rule or the multiplicity adjustment shows up as a changed
// number rather than a silently different method. The values match an independent implementation of
// the same generator, draws and quantile rule. Another seed gives other bounds on the same data.
func TestBootstrapIntervalIsPinnedToItsSeed(t *testing.T) {
	varied := behavior{found: func(s, p int) bool { return (s*7+p)%5 != 0 }, falseReports: func(s int) int { return s % 2 }}
	run := func(seed uint64) Comparison {
		m := evalManifest(t, "alpha", "beta")
		m.Profiles[0].Comparison.Seed = seed
		return compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"},
			Reports: []Report{evalReport(t, m, "alpha", perfect()), evalReport(t, m, "beta", varied)}})
	}
	c := run(1640)
	if c.Method.Tests != 2 || c.Method.PerTestConfidence != 0.975 || c.Method.Seed != 1640 || c.Method.Generator != "splitmix64" {
		t.Fatalf("method %+v", c.Method)
	}
	want := map[string][3]float64{EndpointPrecision: {0.135135, 0.091549, 0.175325}, EndpointRecall: {0.2, 0.1625, 0.23125}}
	for _, d := range c.Differences {
		w := want[d.Endpoint]
		if *d.Difference != w[0] || *d.Lower != w[1] || *d.Upper != w[2] || d.Decision != DecisionSuperior {
			t.Fatalf("%s: %v [%v, %v] %s, want %v", d.Endpoint, *d.Difference, *d.Lower, *d.Upper, d.Decision, w)
		}
	}
	other := run(1641)
	if *other.Differences[0].Lower == *c.Differences[0].Lower && *other.Differences[0].Upper == *c.Differences[0].Upper {
		t.Fatal("another seed produced the same precision interval; the seed is not driving the resamples")
	}
}
