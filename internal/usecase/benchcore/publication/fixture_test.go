package publication

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

// The fixture is one synthetic profile large enough to grade and to compare: fixtureSubjects subjects,
// each with fixturePositives positives and fixtureNegatives negatives of one kind. A second required
// profile needs a lab authorization that was not obtained.
const (
	fixtureProfile   = "sast.fixture.v1"
	labProfile       = "dast.lab.v1"
	fixtureKind      = "file-rule-line"
	fixtureSubjects  = 40
	fixturePositives = 4
	fixtureNegatives = 2
)

func subjectID(s int) string { return fmt.Sprintf("s%02d", s) }

func positiveIdentity(s, p int) map[string]string {
	return map[string]string{"path": subjectID(s) + ".go", "rule": "r", "line": fmt.Sprint(p)}
}

func negativeIdentity(s, n int) map[string]string {
	return map[string]string{"path": subjectID(s) + ".go", "rule": "r", "line": fmt.Sprint(100 + n)}
}

func fixtureTruth() benchcore.TruthSet { return truthFor(fixtureProfile) }

func truthFor(profile string) benchcore.TruthSet {
	t := benchcore.TruthSet{SchemaVersion: benchcore.TruthSchemaVersion, ProfileID: profile, Version: "1"}
	for s := range fixtureSubjects {
		t.Subjects = append(t.Subjects, benchcore.Subject{ID: subjectID(s), Digest: "sha256:" + subjectID(s)})
		for p := range fixturePositives {
			t.Units = append(t.Units, benchcore.TruthUnit{ID: fmt.Sprintf("%s-p%d", subjectID(s), p), SubjectID: subjectID(s), UnitKind: fixtureKind,
				Identity: positiveIdentity(s, p), Label: benchcore.LabelPositive, Provenance: "authored", Authorship: "oracle"})
		}
		for n := range fixtureNegatives {
			t.Units = append(t.Units, benchcore.TruthUnit{ID: fmt.Sprintf("%s-n%d", subjectID(s), n), SubjectID: subjectID(s), UnitKind: fixtureKind,
				Identity: negativeIdentity(s, n), Label: benchcore.LabelNegative, Provenance: "authored", Authorship: "oracle"})
		}
	}
	return t
}

func controlSuites(t *testing.T) []benchcore.ControlSuite {
	t.Helper()
	fixture, digest, err := benchcore.KnownOutcomeFixture()
	if err != nil {
		t.Fatal(err)
	}
	expected, err := benchcore.DigestExpectedOutcomes(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return []benchcore.ControlSuite{
		{ID: benchcore.ControlKnownOutcome, Version: fixture.Version, WorkPackage: "D", FixtureDigest: digest, ExpectedOutcomeDigest: expected},
		{ID: benchcore.ControlIdentityInvariance, Version: fixture.Version, WorkPackage: "D", FixtureDigest: digest, ExpectedOutcomeDigest: expected},
	}
}

func enrollment(engine string) benchcore.Enrollment {
	return benchcore.Enrollment{EngineID: engine, AdapterID: engine + "-adapter", ScoredComponent: benchcore.ScoredComponent{ID: engine + "-core", Provenance: "pinned " + engine + " release"},
		DeclaredCapabilities: []string{fixtureKind}, Track: "default"}
}

// fixtureManifest enters every work package: the fixture profile names A, B, C, E and G, the control
// suites name D, and F is not required. Revision 1; the lab profile is required and not authorized.
func fixtureManifest(t *testing.T, engines ...string) benchcore.ClosureManifest {
	t.Helper()
	truthDigest, err := benchcore.DigestTruth(fixtureTruth())
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]benchcore.WorkPackage{}
	for _, p := range []string{"A", "B", "C", "D", "E", "F", "G"} {
		packages[p] = benchcore.WorkPackage{Summary: "package " + p, Required: p != "F"}
	}
	var enrolled []benchcore.Enrollment
	for _, e := range engines {
		enrolled = append(enrolled, enrollment(e))
	}
	profile := benchcore.Profile{ID: fixtureProfile, WorkPackages: []string{"A", "B", "C", "E", "G"}, TaskFamily: "sast", UnitKinds: []string{fixtureKind},
		Population:     benchcore.Population{Subjects: fixtureSubjects, TruthUnits: fixtureSubjects * (fixturePositives + fixtureNegatives), Positives: fixtureSubjects * fixturePositives, Negatives: fixtureSubjects * fixtureNegatives},
		SupportedScope: "synthetic files", Corpus: benchcore.Identity{ID: "corpus", Version: "1", Digest: "sha256:corpus"}, Truth: benchcore.Identity{ID: "truth", Version: "1", Digest: truthDigest},
		Scorer: benchcore.Identity{ID: "benchcore", Version: "t", Digest: "sha256:scorer"}, MatchingPolicy: benchcore.Identity{ID: "exact", Digest: "sha256:m"},
		Thresholds:          benchcore.Thresholds{MinimumRecall: 0.8, MinimumPrecision: 0.8, MaximumUnknown: 0, MarginRationale: "fixture"},
		MinimumTruthSupport: benchcore.Support{Positives: 30, Negatives: 30, Rationale: "fixture"},
		RequiredEnrollment:  enrolled, Disposition: benchcore.DispositionRequired, ExecutionAuthorization: benchcore.Authorization{Kind: "none", Status: benchcore.AuthorizationNone},
		Comparison: &benchcore.ComparisonPlan{Endpoints: []string{benchcore.EndpointRecall, benchcore.EndpointPrecision}, NoninferiorityMargin: 0.05, Confidence: 0.95,
			Resamples: 2000, Seed: 1640, MinimumClusters: 20, Multiplicity: benchcore.MultiplicityBonferroni, Rationale: "fixture plan"}}
	lab := profile
	lab.ID, lab.WorkPackages, lab.Comparison = labProfile, []string{"E"}, nil
	lab.RequiredEnrollment = []benchcore.Enrollment{enrollment(engines[0])}
	labDigest, err := benchcore.DigestTruth(truthFor(labProfile))
	if err != nil {
		t.Fatal(err)
	}
	lab.Truth.Digest = labDigest
	lab.ExecutionAuthorization = benchcore.Authorization{Kind: "rules-of-engagement", Status: benchcore.AuthorizationNotObtained}
	return benchcore.ClosureManifest{SchemaVersion: benchcore.ManifestSchemaVersion, ManifestID: "fixture", Revision: 1, Claim: "fixture claim", PopulationStatement: "fixture population",
		WorkPackages: packages, Profiles: []benchcore.Profile{profile, lab}, ControlSuites: controlSuites(t),
		Lanes: []benchcore.Lane{{ID: "offline", ProfileIDs: []string{fixtureProfile}, Disposition: benchcore.DispositionRequired, AuthorizationStatus: benchcore.AuthorizationNone},
			{ID: "lab", ProfileIDs: []string{labProfile}, Disposition: benchcore.DispositionRequired, AuthorizationStatus: benchcore.AuthorizationNotObtained}}}
}

// withoutLab drops the unauthorized lab profile and its lane, so the manifest can close.
func withoutLab(m benchcore.ClosureManifest) benchcore.ClosureManifest {
	m.Profiles = []benchcore.Profile{m.Profiles[0]}
	m.Lanes = []benchcore.Lane{m.Lanes[0]}
	return m
}

// behavior: found reports whether the engine reports positive p on subject s; falseReports is how many
// negatives it reports on subject s.
type behavior struct {
	found        func(s, p int) bool
	falseReports func(s int) int
}

func perfect() behavior {
	return behavior{found: func(int, int) bool { return true }, falseReports: func(int) int { return 0 }}
}

func missesHalf() behavior {
	return behavior{found: func(_, p int) bool { return p%2 == 0 }, falseReports: func(int) int { return 0 }}
}

func missesOne() behavior {
	return behavior{found: func(s, p int) bool { return s != 0 || p != 0 }, falseReports: func(int) int { return 0 }}
}

func observations(engine string, profile string, b behavior) []benchcore.Observation {
	var out []benchcore.Observation
	e := enrollment(engine)
	for s := range fixtureSubjects {
		o := benchcore.Observation{SchemaVersion: benchcore.ObservationSchemaVersion, ProfileID: profile,
			Engine:  benchcore.EngineIdentity{EngineID: engine, AdapterID: e.AdapterID, AdapterVersion: "1", ScoredComponent: e.ScoredComponent},
			Subject: benchcore.Subject{ID: subjectID(s), Digest: "sha256:" + subjectID(s)}, State: benchcore.StateComplete, DeclaredCapabilities: []string{fixtureKind},
			Normalization: benchcore.Identity{ID: "exact", Digest: "sha256:m"}, RawEvidenceDigest: "sha256:raw"}
		for p := range fixturePositives {
			if b.found(s, p) {
				o.Findings = append(o.Findings, benchcore.Finding{UnitKind: fixtureKind, Identity: positiveIdentity(s, p)})
			}
		}
		for n := range min(b.falseReports(s), fixtureNegatives) {
			o.Findings = append(o.Findings, benchcore.Finding{UnitKind: fixtureKind, Identity: negativeIdentity(s, n)})
		}
		out = append(out, o)
	}
	return out
}

func buildReport(t *testing.T, m benchcore.ClosureManifest, profile, engine, runKey string, b behavior) benchcore.Report {
	t.Helper()
	receipt, err := benchcore.NewRunStartReceipt(m, benchcore.RunStart{ProfileID: profile, RunKey: runKey, ImplementationCommit: "commit-" + runKey, RunnerIdentity: "test"})
	if err != nil {
		t.Fatal(err)
	}
	obs := observations(engine, profile, b)
	r, err := benchcore.BuildReport(m, receipt, benchcore.Binding{Engine: obs[0].Engine, Truth: truthFor(profile), Observations: obs})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func asJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// artefactSet is an artefact directory under construction, keyed by path.
type artefactSet map[string][]byte

func (a artefactSet) list() []Artefact {
	var out []Artefact
	for p, d := range a {
		out = append(out, Artefact{Path: p, Data: d})
	}
	return out
}

func evaluateOK(t *testing.T, m benchcore.ClosureManifest, a artefactSet) Evaluation {
	t.Helper()
	ev, err := Evaluate(m, a.list())
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// readCommitted reads a committed closure manifest revision.
func readCommitted(t *testing.T, revision int) []byte {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("../../../../docs/benchmarks/closure-manifest-v%d.json", revision))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func compareOK(t *testing.T, m benchcore.ClosureManifest, req benchcore.ComparisonRequest) benchcore.Comparison {
	t.Helper()
	req.Truth = fixtureTruth()
	c, err := benchcore.Compare(m, req)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
