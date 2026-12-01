package benchcore

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

func missesFirstPositive() behavior {
	return behavior{found: func(_, p int) bool { return p != 0 }, falseReports: func(int) int { return 0 }}
}

// TestReportKeepsValidityApartFromGrade: a complete, correctly scored run is valid whatever the engine
// did; only the grade reflects misses and false reports. An invalid measurement is ungraded.
func TestReportKeepsValidityApartFromGrade(t *testing.T) {
	m := evalManifest(t, "alpha")
	cases := []struct {
		name      string
		mutate    func(*ClosureManifest)
		behavior  behavior
		validity  string
		grade     string
		recallMet bool
	}{
		{"perfect engine passes", nil, perfect(), "valid", GradePass, true},
		{"missed positives fail and stay valid", nil, missesFirstPositive(), "valid", GradeFail, false},
		{"false reports fail and stay valid", nil, behavior{found: func(int, int) bool { return true }, falseReports: func(int) int { return 2 }}, "valid", GradeFail, true},
		{"nothing reported fails and stays valid", nil, behavior{found: func(int, int) bool { return false }, falseReports: func(int) int { return 0 }}, "valid", GradeFail, false},
		{"a failed control suite makes the run invalid and ungraded", func(m *ClosureManifest) {
			m.ControlSuites = append(m.ControlSuites, ControlSuite{ID: "unknown-suite", Version: "1", WorkPackage: "D", FixtureDigest: "sha256:x", ExpectedOutcomeDigest: "sha256:y"})
		}, perfect(), "invalid", GradeUngraded, true},
		{"no published criteria is not a pass", func(m *ClosureManifest) { m.Profiles[0].Thresholds = Thresholds{} }, perfect(), "valid", GradeNoCriteria, true},
		{"a rationale and an unknown ceiling alone are not criteria", func(m *ClosureManifest) {
			m.Profiles[0].Thresholds = Thresholds{MaximumUnknown: 0.1, MarginRationale: "only a ceiling"}
		}, behavior{found: func(int, int) bool { return false }, falseReports: func(int) int { return 0 }}, "valid", GradeNoCriteria, true},
		{"thin support is descriptive", func(m *ClosureManifest) { m.Profiles[0].MinimumTruthSupport.Positives = 1000 }, perfect(), "valid", GradeDescriptive, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := evalManifest(t, "alpha")
			if tc.mutate != nil {
				tc.mutate(&m)
			}
			r := evalReport(t, m, "alpha", tc.behavior)
			if r.Scorecard.Validity.Status != tc.validity || r.Assessment.Grade != tc.grade || r.Scorecard.EngineGrade != tc.grade {
				t.Fatalf("validity %s grade %s/%s, want %s %s", r.Scorecard.Validity.Status, r.Assessment.Grade, r.Scorecard.EngineGrade, tc.validity, tc.grade)
			}
			if got := r.Assessment.Kinds[0].Checks[0]; got.Criterion != CriterionMinimumRecall || got.Met != tc.recallMet {
				t.Fatalf("recall check %+v, want met %t", got, tc.recallMet)
			}
			if err := ValidateReport(m, r); err != nil {
				t.Fatalf("a built report must validate: %v", err)
			}
		})
	}
	_ = m
}

// TestReportCoverageStatesStayDistinct: every reason a unit was not assessed has its own count, and
// positives the engine never judged are reported apart from misses.
func TestReportCoverageStatesStayDistinct(t *testing.T) {
	m := evalManifest(t, "alpha")
	b := perfect()
	b.state = func(s int) string {
		switch s {
		case 0:
			return StateFailed
		case 1:
			return StateIncomplete
		case 2:
			return StateUnsupported
		case 3:
			return StateUnknown
		}
		return ""
	}
	b.skip = func(s int) bool { return s == 4 }
	r := evalReport(t, m, "alpha", b)
	per := evalPositives + evalNegatives
	want := Coverage{Units: evalSubjects * per, Assessed: (evalSubjects - 5) * per, Unsupported: per, Unknown: per, NotExecuted: per,
		Incomplete: per, ExecutionFailed: per, PositivesNotAssessed: 5 * evalPositives}
	if got := r.Kinds[0].EndToEnd.Coverage; got != want {
		t.Fatalf("coverage %+v, want %+v", got, want)
	}
	if r.Scorecard.Validity.Status != "valid" {
		t.Fatal("unassessed subjects are a fact about the engine, not an invalid measurement")
	}
}

// TestReportIntervalsAreWilson pins the interval arithmetic on the fixture.
func TestReportIntervalsAreWilson(t *testing.T) {
	r := evalReport(t, evalManifest(t, "alpha"), "alpha", missesFirstPositive())
	got := r.Kinds[0].EndToEnd.Recall
	if got == nil || got.Successes != 120 || got.Trials != 160 || got.Value != 0.75 || got.Lower != 0.677576 || got.Upper != 0.810701 {
		t.Fatalf("recall %+v", got)
	}
	if p := r.Kinds[0].EndToEnd.Precision; p == nil || p.Value != 1 || p.Upper != 1 || p.Lower >= 1 {
		t.Fatalf("precision %+v", p)
	}
}

// TestReportIsDeterministicAndBlindToEngineIdentity: the same inputs in any order give the same bytes,
// and renaming the engine changes nothing but the identity fields.
func TestReportIsDeterministicAndBlindToEngineIdentity(t *testing.T) {
	m := evalManifest(t, "alpha", "omega")
	b := behavior{found: func(s, p int) bool { return (s+p)%3 != 0 }, falseReports: func(s int) int { return s % 2 }}
	first := evalReport(t, m, "alpha", b)
	encoded, err := benchmark.CanonicalJSON(first)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := NewRunStartReceipt(m, RunStart{ProfileID: evalProfile, RunKey: "run-alpha", ImplementationCommit: "run-alpha", RunnerIdentity: "test"})
	if err != nil {
		t.Fatal(err)
	}
	obs := evalObservations("alpha", b)
	for i, j := 0, len(obs)-1; i < j; i, j = i+1, j-1 {
		obs[i], obs[j] = obs[j], obs[i]
	}
	for i := range obs {
		f := obs[i].Findings
		for x, y := 0, len(f)-1; x < y; x, y = x+1, y-1 {
			f[x], f[y] = f[y], f[x]
		}
	}
	truth := evalTruth()
	for i, j := 0, len(truth.Units)-1; i < j; i, j = i+1, j-1 {
		truth.Units[i], truth.Units[j] = truth.Units[j], truth.Units[i]
	}
	again, err := BuildReport(m, receipt, Binding{Engine: obs[0].Engine, Truth: truth, Observations: obs})
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := benchmark.CanonicalJSON(again)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, reencoded) {
		t.Fatal("reordering the inputs changed the report bytes")
	}
	renamed := evalReport(t, m, "omega", b)
	if !reflect.DeepEqual(first.Kinds, renamed.Kinds) || !reflect.DeepEqual(first.Subjects, renamed.Subjects) || !reflect.DeepEqual(first.Assessment, renamed.Assessment) {
		t.Fatal("renaming the engine changed a metric, a subject cell or the assessment")
	}
}

// TestValidateReportRefusesEditedSections: every derived section must equal what the embedded scorecard
// implies, so a report cannot carry a better grade, count or track than its scorecard.
func TestValidateReportRefusesEditedSections(t *testing.T) {
	m := evalManifest(t, "alpha")
	base := evalReport(t, m, "alpha", missesFirstPositive())
	// reid recomputes both ids, so each case is caught by a consistency check, not by a stale id.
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
		"grade": func(r Report) Report { r.Assessment.Grade = GradePass; return reid(r) },
		"check": func(r Report) Report {
			r.Assessment.Kinds = append([]KindAssessment(nil), r.Assessment.Kinds...)
			r.Assessment.Kinds[0].Checks = append([]CriterionCheck(nil), r.Assessment.Kinds[0].Checks...)
			r.Assessment.Kinds[0].Checks[0].Met = true
			return reid(r)
		},
		"support": func(r Report) Report {
			r.Assessment.Kinds = append([]KindAssessment(nil), r.Assessment.Kinds...)
			r.Assessment.Kinds[0].Positives = 9
			return reid(r)
		},
		"kind metrics": func(r Report) Report {
			r.Kinds = append([]KindReport(nil), r.Kinds...)
			r.Kinds[0].EndToEnd.Counts.TruePositives++
			return reid(r)
		},
		"subject cells": func(r Report) Report {
			r.Subjects = append([]SubjectCells(nil), r.Subjects...)
			cells := append([]CellMetrics(nil), r.Subjects[0].Cells...)
			cells[0].EndToEnd.TruePositives++
			cells[0].EndToEnd.FalseNegatives--
			r.Subjects[0].Cells = cells
			return reid(r)
		},
		"track":       func(r Report) Report { r.Track = "tuned"; return reid(r) },
		"limitations": func(r Report) Report { r.Limitations = nil; return reid(r) },
		"interval method": func(r Report) Report {
			r.IntervalMethod.Confidence = 0.99
			return reid(r)
		},
		"performance": func(r Report) Report { r.Performance.Status = "measured"; return reid(r) },
		"duplicate subject": func(r Report) Report {
			r.Subjects = append([]SubjectCells(nil), r.Subjects...)
			r.Subjects[1].SubjectID = r.Subjects[0].SubjectID
			return reid(r)
		},
		"negatives above the cell": func(r Report) Report {
			r.Scorecard.TruthSupport = []KindSupport{{UnitKind: evalKind, Positives: evalSubjects * evalPositives, Negatives: 9999}}
			r.Assessment = assess(m.Profiles[0], supportMap(r.Scorecard.TruthSupport), r.Scorecard)
			return reid(r)
		},
		"negatives below the judged ones": func(r Report) Report {
			r.Scorecard.TruthSupport = []KindSupport{{UnitKind: evalKind, Positives: evalSubjects * evalPositives, Negatives: 1}}
			r.Assessment = assess(m.Profiles[0], supportMap(r.Scorecard.TruthSupport), r.Scorecard)
			r.Scorecard.EngineGrade = r.Assessment.Grade
			return reid(r)
		},
		"thresholds": func(r Report) Report { r.Thresholds.MinimumRecall = 0.5; return reid(r) },
		"id":         func(r Report) Report { r.ID = "sha256:other"; return r },
		"scorecard grade": func(r Report) Report {
			r.Scorecard.EngineGrade = GradePass
			r.Assessment.Grade = GradePass
			return reid(r)
		},
	}
	if err := ValidateReport(m, base); err != nil {
		t.Fatal(err)
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateReport(m, edit(base)); !errors.Is(err, ErrInvalidReport) {
				t.Fatalf("ValidateReport = %v, want ErrInvalidReport", err)
			}
		})
	}
}

// TestScoreSubjectsSumToScore: on every control case the per-subject cells add up to the profile's cells.
func TestScoreSubjectsSumToScore(t *testing.T) {
	fixture, _, err := KnownOutcomeFixture()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, c := range fixture.Cases {
		if c.ExpectError {
			continue
		}
		in := ScoringInput{Truth: c.Truth, Observations: c.Observations, Capabilities: c.Capabilities}
		cells, err := Score(in)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		subjects, err := ScoreSubjects(in)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !reflect.DeepEqual(SumSubjects(subjects), cells) {
			t.Fatalf("%s: subjects sum to %+v, cells are %+v", c.Name, SumSubjects(subjects), cells)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no control case was checked")
	}
}

// TestScoreSubjectsKeepsUnmatchedFindingsOnTheirSubject: in a closed world an unmatched finding is a
// false report of the subject it was reported on, so a cluster resample carries it with that subject.
func TestScoreSubjectsKeepsUnmatchedFindingsOnTheirSubject(t *testing.T) {
	truth := evalTruth()
	truth.ClosedWorld = true
	obs := evalObservations("alpha", perfect())
	obs[3].Findings = append(obs[3].Findings, Finding{UnitKind: evalKind, Identity: map[string]string{"path": "elsewhere.go", "rule": "r", "line": "1"}})
	subjects, err := ScoreSubjects(ScoringInput{Truth: truth, Observations: obs, Capabilities: []string{evalKind}})
	if err != nil {
		t.Fatal(err)
	}
	if len(subjects) != evalSubjects {
		t.Fatalf("%d subjects", len(subjects))
	}
	for _, s := range subjects {
		want := 0
		if s.SubjectID == subjectID(3) {
			want = 1
		}
		if got := s.Cells[0].EndToEnd.UnmatchedFindings; got != want {
			t.Fatalf("subject %s has %d unmatched findings, want %d", s.SubjectID, got, want)
		}
	}
}

func TestManifestValidatesComparisonPlanAndTrack(t *testing.T) {
	cases := map[string]func(*ComparisonPlan, *Enrollment){
		"no endpoint":            func(p *ComparisonPlan, _ *Enrollment) { p.Endpoints = nil },
		"unknown endpoint":       func(p *ComparisonPlan, _ *Enrollment) { p.Endpoints = []string{"f1"} },
		"duplicate endpoint":     func(p *ComparisonPlan, _ *Enrollment) { p.Endpoints = []string{EndpointRecall, EndpointRecall} },
		"zero margin":            func(p *ComparisonPlan, _ *Enrollment) { p.NoninferiorityMargin = 0 },
		"negative superiority":   func(p *ComparisonPlan, _ *Enrollment) { p.SuperiorityMargin = -0.1 },
		"confidence too low":     func(p *ComparisonPlan, _ *Enrollment) { p.Confidence = 0.5 },
		"confidence one":         func(p *ComparisonPlan, _ *Enrollment) { p.Confidence = 1 },
		"too few resamples":      func(p *ComparisonPlan, _ *Enrollment) { p.Resamples = 999 },
		"too many resamples":     func(p *ComparisonPlan, _ *Enrollment) { p.Resamples = MaximumResamples + 1 },
		"too few clusters":       func(p *ComparisonPlan, _ *Enrollment) { p.MinimumClusters = MinimumClusterFloor - 1 },
		"margin past 6 decimals": func(p *ComparisonPlan, _ *Enrollment) { p.NoninferiorityMargin = 0.0500004 },
		"no multiplicity":        func(p *ComparisonPlan, _ *Enrollment) { p.Multiplicity = "" },
		"no rationale":           func(p *ComparisonPlan, _ *Enrollment) { p.Rationale = " " },
		"track not canonical":    func(_ *ComparisonPlan, e *Enrollment) { e.Track = "Tuned" },
		"track with whitespace":  func(_ *ComparisonPlan, e *Enrollment) { e.Track = " default" },
	}
	if err := evalManifest(t, "alpha").Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := evalManifest(t, "alpha")
			mutate(m.Profiles[0].Comparison, &m.Profiles[0].RequiredEnrollment[0])
			if err := m.Validate(); !errors.Is(err, ErrInvalidManifest) || !strings.Contains(err.Error(), "profile "+evalProfile) {
				t.Fatalf("Validate = %v, want ErrInvalidManifest", err)
			}
		})
	}
}
