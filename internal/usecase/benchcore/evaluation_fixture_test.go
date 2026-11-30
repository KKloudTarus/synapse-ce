package benchcore

import (
	"fmt"
	"testing"
)

// The evaluation fixture is a synthetic profile large enough to clear its support minimum: evalSubjects
// subjects, each with evalPositives positives and evalNegatives negatives of one kind. An engine's
// behavior says, per subject index, which positives it reports and how many negatives it reports.
const (
	evalProfile   = "eval.v1"
	evalKind      = "file-rule-line"
	evalSubjects  = 40
	evalPositives = 4
	evalNegatives = 2
)

type behavior struct {
	// found reports whether the engine reports positive p on subject s.
	found func(s, p int) bool
	// falseReports is how many negatives the engine reports on subject s.
	falseReports func(s int) int
	// state overrides the observation state on subject s; empty means complete.
	state func(s int) string
	// skip leaves subject s without an observation.
	skip func(s int) bool
}

func perfect() behavior {
	return behavior{found: func(int, int) bool { return true }, falseReports: func(int) int { return 0 }}
}

func subjectID(s int) string { return fmt.Sprintf("s%02d", s) }

func positiveIdentity(s, p int) map[string]string {
	return map[string]string{"path": subjectID(s) + ".go", "rule": "r", "line": fmt.Sprint(p)}
}

func negativeIdentity(s, n int) map[string]string {
	return map[string]string{"path": subjectID(s) + ".go", "rule": "r", "line": fmt.Sprint(100 + n)}
}

func evalTruth() TruthSet {
	t := TruthSet{SchemaVersion: TruthSchemaVersion, ProfileID: evalProfile, Version: "1"}
	for s := range evalSubjects {
		t.Subjects = append(t.Subjects, Subject{ID: subjectID(s), Digest: "sha256:" + subjectID(s)})
		for p := range evalPositives {
			t.Units = append(t.Units, TruthUnit{ID: fmt.Sprintf("%s-p%d", subjectID(s), p), SubjectID: subjectID(s), UnitKind: evalKind,
				Identity: positiveIdentity(s, p), Label: LabelPositive, Provenance: "authored", Authorship: "oracle"})
		}
		for n := range evalNegatives {
			t.Units = append(t.Units, TruthUnit{ID: fmt.Sprintf("%s-n%d", subjectID(s), n), SubjectID: subjectID(s), UnitKind: evalKind,
				Identity: negativeIdentity(s, n), Label: LabelNegative, Provenance: "authored", Authorship: "oracle"})
		}
	}
	return t
}

func evalEnrollment(engine, track string) Enrollment {
	return Enrollment{EngineID: engine, AdapterID: engine + "-adapter", ScoredComponent: ScoredComponent{ID: engine + "-component", Provenance: "pinned"},
		DeclaredCapabilities: []string{evalKind}, Track: track}
}

func evalPlan() *ComparisonPlan {
	return &ComparisonPlan{Endpoints: []string{EndpointRecall, EndpointPrecision}, NoninferiorityMargin: 0.05, SuperiorityMargin: 0,
		Confidence: 0.95, Resamples: 5000, Seed: 1640, MinimumClusters: 20, Multiplicity: MultiplicityBonferroni, Rationale: "test plan"}
}

// evalManifest enrolls the given engines on the default track with a comparison plan.
func evalManifest(t *testing.T, engines ...string) ClosureManifest {
	t.Helper()
	truthDigest, err := DigestTruth(evalTruth())
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]WorkPackage{}
	for _, p := range []string{"A", "B", "C", "D", "E", "F", "G"} {
		packages[p] = WorkPackage{Summary: p, Required: true}
	}
	var enrollment []Enrollment
	for _, e := range engines {
		enrollment = append(enrollment, evalEnrollment(e, "default"))
	}
	return ClosureManifest{SchemaVersion: ManifestSchemaVersion, ManifestID: "eval", Revision: 1, Claim: "c", PopulationStatement: "p", WorkPackages: packages,
		Profiles: []Profile{{ID: evalProfile, WorkPackages: []string{"C"}, TaskFamily: "sast", UnitKinds: []string{evalKind},
			Population: Population{Subjects: evalSubjects, TruthUnits: evalSubjects * (evalPositives + evalNegatives), Positives: evalSubjects * evalPositives, Negatives: evalSubjects * evalNegatives},
			Corpus:     Identity{ID: "corpus", Digest: "sha256:corpus"}, Truth: Identity{ID: "truth", Version: "1", Digest: truthDigest},
			Scorer: Identity{ID: "benchcore", Version: "t", Digest: "sha256:scorer"}, MatchingPolicy: Identity{ID: "exact", Digest: "sha256:m"},
			Thresholds:          Thresholds{MinimumRecall: 0.8, MinimumPrecision: 0.8, MaximumUnknown: 0, MarginRationale: "test"},
			MinimumTruthSupport: Support{Positives: 30, Negatives: 30, Rationale: "test"},
			RequiredEnrollment:  enrollment, Disposition: DispositionRequired, ExecutionAuthorization: Authorization{Kind: "none", Status: AuthorizationNone},
			Comparison: evalPlan()}},
		ControlSuites: realControlSuites(t)}
}

func evalObservations(engine string, b behavior) []Observation {
	var out []Observation
	for s := range evalSubjects {
		if b.skip != nil && b.skip(s) {
			continue
		}
		o := Observation{SchemaVersion: ObservationSchemaVersion, ProfileID: evalProfile,
			Engine:  EngineIdentity{EngineID: engine, AdapterID: engine + "-adapter", AdapterVersion: "1", ScoredComponent: ScoredComponent{ID: engine + "-component", Provenance: "pinned"}},
			Subject: Subject{ID: subjectID(s), Digest: "sha256:" + subjectID(s)}, State: StateComplete, DeclaredCapabilities: []string{evalKind},
			Normalization: Identity{ID: "exact", Digest: "sha256:m"}, RawEvidenceDigest: "sha256:raw"}
		if b.state != nil && b.state(s) != "" {
			o.State = b.state(s)
			if o.State == StateFailed {
				o.ExecutionError = "exit 1"
			}
		}
		for p := range evalPositives {
			if b.found(s, p) {
				o.Findings = append(o.Findings, Finding{UnitKind: evalKind, Identity: positiveIdentity(s, p)})
			}
		}
		for n := range min(b.falseReports(s), evalNegatives) {
			o.Findings = append(o.Findings, Finding{UnitKind: evalKind, Identity: negativeIdentity(s, n)})
		}
		out = append(out, o)
	}
	return out
}

func evalReport(t *testing.T, m ClosureManifest, engine string, b behavior) Report {
	t.Helper()
	return evalReportRun(t, m, engine, "run-"+engine, b)
}

func evalReportRun(t *testing.T, m ClosureManifest, engine, runKey string, b behavior) Report {
	t.Helper()
	receipt, err := NewRunStartReceipt(m, RunStart{ProfileID: evalProfile, RunKey: runKey, ImplementationCommit: runKey, RunnerIdentity: "test"})
	if err != nil {
		t.Fatal(err)
	}
	obs := evalObservations(engine, b)
	r, err := BuildReport(m, receipt, Binding{Engine: obs[0].Engine, Truth: evalTruth(), Observations: obs})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
