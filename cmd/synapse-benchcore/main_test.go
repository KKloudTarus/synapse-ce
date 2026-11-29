package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/scabench"
)

const (
	manifestPath   = "../../docs/benchmarks/closure-manifest-v1.json"
	manifestV2Path = "../../docs/benchmarks/closure-manifest-v2.json"
	oraclePath     = "../../internal/usecase/scabench/corpus/oracle.json"
	catalogPath    = "../../internal/usecase/scabench/corpus/catalog.json"
	profile        = "sca.component-advisory.v1"
)

func runOK(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != want {
		t.Fatalf("%v: exit %d, want %d; stderr %s", args, code, want, stderr.String())
	}
	return stdout.Bytes()
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// legacySet writes a legacy observation set in which every engine reports every affected relation.
func legacySet(t *testing.T, dir string) string {
	t.Helper()
	cf, err := os.Open(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cf.Close() }()
	catalog, err := scabench.DecodeCatalog(cf)
	if err != nil {
		t.Fatal(err)
	}
	of, err := os.Open(oraclePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = of.Close() }()
	oracle, err := scabench.DecodeOracle(of)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := scabench.DigestCatalog(catalog)
	if err != nil {
		t.Fatal(err)
	}
	hex := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	set := scabench.ObservationSet{SchemaVersion: scabench.ObservationSchemaVersion, CatalogRevision: catalog.Revision, CatalogDigest: digest}
	for _, engine := range scabench.Engines() {
		for _, target := range catalog.Targets {
			o := scabench.Observation{SchemaVersion: scabench.ObservationSchemaVersion, CatalogRevision: catalog.Revision, CatalogDigest: digest,
				Engine: engine, EngineVersion: "v1", EngineBinaryDigest: hex("c"), DatabaseBuild: "db", DatabaseDigest: hex("d"),
				EnvironmentID: "linux", EnvironmentDigest: hex("e"), TargetID: target.ID, TargetDigest: target.Digest, SBOMDigest: target.SBOMDigest,
				State: scabench.ObservationComplete, RawOutputDigest: hex("f"), ConfigDigest: hex("1")}
			for _, c := range oracle.Cases {
				if c.TargetID == target.ID && c.Truth == scabench.TruthAffected {
					o.Findings = append(o.Findings, scabench.Finding{Component: c.Component, AdvisoryID: c.AdvisoryID})
				}
			}
			set.Observations = append(set.Observations, o)
		}
	}
	var buf bytes.Buffer
	if err := scabench.EncodeObservationSet(&buf, set); err != nil {
		t.Fatal(err)
	}
	return writeFile(t, dir, "observations.json", buf.Bytes())
}

// TestCLIScoresTwoEnginesThroughOneCore runs the documented flow over the committed manifest: controls,
// truth, one observation file per engine, a receipt, a scorecard per engine, and the closure status.
func TestCLIScoresTwoEnginesThroughOneCore(t *testing.T) {
	dir := t.TempDir()
	var controls []benchcore.ControlSuiteResult
	if err := json.Unmarshal(runOK(t, exitOK, "controls", "-manifest", manifestPath), &controls); err != nil || len(controls) != 2 || !controls[0].Passed || !controls[1].Passed {
		t.Fatalf("controls = %+v, %v", controls, err)
	}
	truth := writeFile(t, dir, "truth.json", runOK(t, exitOK, "truth-from-scabench", "-oracle", oraclePath, "-catalog", catalogPath, "-profile", profile, "-version", "oracle@same-sbom-linux-20260922"))
	digest := strings.TrimSpace(string(runOK(t, exitOK, "digest", "-kind", "truth", "-file", truth)))
	m, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), digest) {
		t.Fatalf("truth digest %s is not the one the manifest froze", digest)
	}
	set := legacySet(t, dir)
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestPath, "-profile", profile, "-run-key", "cli-test", "-commit", "test", "-runner", "go-test"))
	var cards []string
	for _, engine := range []string{"owned", "grype", "trivy", "osv-scanner"} {
		obs := writeFile(t, dir, engine+"-obs.json", runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestPath, "-profile", profile, "-engine", engine))
		cardJSON := runOK(t, exitOK, "score", "-manifest", manifestPath, "-receipt", receipt, "-truth", truth, "-observations", obs)
		var card benchcore.Scorecard
		if err := json.Unmarshal(cardJSON, &card); err != nil {
			t.Fatal(err)
		}
		if card.Engine.EngineID != engine || card.Validity.Status != "valid" || card.EngineGrade != benchcore.GradeDescriptive {
			t.Fatalf("%s card: engine %s validity %+v grade %s", engine, card.Engine.EngineID, card.Validity, card.EngineGrade)
		}
		cardPath := writeFile(t, dir, engine+"-card.json", cardJSON)
		cards = append(cards, cardPath)
		runOK(t, exitOK, "verify", "-manifest", manifestPath, "-receipt", receipt, "-truth", truth, "-observations", obs, "-card", cardPath)
		// A card whose content was edited and its id recomputed is consistent but not what the core computed.
		var forged map[string]any
		if err := json.Unmarshal(cardJSON, &forged); err != nil {
			t.Fatal(err)
		}
		forged["engine_grade"] = "pass"
		forged["id"] = "sha256:" + strings.Repeat("a", 64)
		raw, err := json.Marshal(forged)
		if err != nil {
			t.Fatal(err)
		}
		runOK(t, exitError, "verify", "-manifest", manifestPath, "-receipt", receipt, "-truth", truth, "-observations", obs, "-card", writeFile(t, dir, engine+"-forged.json", raw))
	}
	statusJSON := runOK(t, exitNotClosed, append([]string{"status", "-manifest", manifestPath}, cards...)...)
	var status statusReport
	if err := json.Unmarshal(statusJSON, &status); err != nil {
		t.Fatal(err)
	}
	if status.Closed || status.Profiles[profile] != benchcore.ProfileExecuted || status.Profiles["work_package:E"] != benchcore.WorkPackageNotEntered {
		t.Fatalf("status = %+v", status)
	}
	// Three of the four enrolled engines leave the profile unexecuted.
	statusJSON = runOK(t, exitNotClosed, append([]string{"status", "-manifest", manifestPath}, cards[:3]...)...)
	if err := json.Unmarshal(statusJSON, &status); err != nil {
		t.Fatal(err)
	}
	if status.Profiles[profile] != benchcore.ProfileNotExecuted {
		t.Fatalf("status with three engines = %+v", status)
	}
}

// TestCLIRefusesAnUnenrolledEngineAndBadUsage covers the error exits.
func TestCLIRefusesAnUnenrolledEngineAndBadUsage(t *testing.T) {
	dir := t.TempDir()
	set := legacySet(t, dir)
	raw, err := os.ReadFile(set)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["catalog_digest"] = "sha256:" + strings.Repeat("0", 64)
	for _, o := range doc["observations"].([]any) {
		o.(map[string]any)["catalog_digest"] = doc["catalog_digest"]
	}
	other, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	runOK(t, exitError, "observe-scabench", "-observations", writeFile(t, dir, "other-catalog.json", other), "-manifest", manifestPath, "-profile", profile, "-engine", "owned")
	runOK(t, exitError, "observe-scabench", "-observations", set, "-manifest", manifestPath, "-profile", profile, "-engine", "unknown-engine")
	runOK(t, exitUsage, "score", "-manifest", manifestPath)
	runOK(t, exitUsage, "score", "-controls", "x.json")
	runOK(t, exitUsage, "no-such-command")
	runOK(t, exitUsage)
}

// TestTheAdapterStepCannotReachTheOracle is the access-denial half of the oracle-isolation control
// (#1640 WP D). The adapter step runs from a copy of the repository layout in which the oracle, at the
// path the corpus keeps it, is in turn a faithful copy, rewritten, unreadable and absent. The observation
// set reports not-affected relations too, so an adapter that consulted the oracle to drop them, or to
// shape anything else, would change its output. Its output is byte-identical every time. The truth side
// does follow a rewritten oracle, and score refuses a truth the manifest did not freeze.
func TestTheAdapterStepCannotReachTheOracle(t *testing.T) {
	dir := t.TempDir()
	set := legacySetWithNotAffected(t, dir)
	original, err := os.ReadFile(oraclePath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(manifestV2Path)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := filepath.Abs(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	var oracle scabench.Oracle
	if err := json.Unmarshal(original, &oracle); err != nil {
		t.Fatal(err)
	}
	for i, c := range oracle.Cases {
		if c.Truth == scabench.TruthAffected {
			oracle.Cases[i].Truth = scabench.TruthNotAffected // one relation relabelled: a new truth version
			break
		}
	}
	rewritten, err := json.Marshal(oracle)
	if err != nil {
		t.Fatal(err)
	}

	// A copy of the repository layout around the command, with the oracle where the corpus keeps it.
	root := t.TempDir()
	cwd := filepath.Join(root, "cmd", "synapse-benchcore")
	corpus := filepath.Join(root, "internal", "usecase", "scabench", "corpus")
	for _, d := range []string{cwd, corpus, filepath.Join(root, "docs", "benchmarks")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "docs", "benchmarks"), "closure-manifest-v2.json", manifest)
	reachable := filepath.Join(corpus, "oracle.json")
	t.Chdir(cwd)

	observe := func() []byte {
		return runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestV2Path, "-profile", profile, "-engine", "grype")
	}
	place := func(data []byte, mode os.FileMode) {
		_ = os.Chmod(reachable, 0o600)
		if err := os.WriteFile(reachable, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(reachable, mode); err != nil {
			t.Fatal(err)
		}
	}
	place(original, 0o600)
	baseline := observe()
	if !bytes.Contains(baseline, []byte("CVE")) && !bytes.Contains(baseline, []byte("findings")) {
		t.Fatalf("baseline observations look empty: %s", baseline)
	}
	place(rewritten, 0o600)
	if !bytes.Equal(observe(), baseline) {
		t.Fatal("the adapter's output followed a rewritten oracle")
	}
	place(original, 0)
	if !bytes.Equal(observe(), baseline) {
		t.Fatal("the adapter's output changed with the oracle unreadable")
	}
	_ = os.Chmod(reachable, 0o600)
	if err := os.Remove(reachable); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(observe(), baseline) {
		t.Fatal("the adapter's output changed with the oracle absent")
	}

	truth := func(name string, data []byte) string {
		oracleFile := writeFile(t, dir, name, data)
		return writeFile(t, dir, "truth-"+name, runOK(t, exitOK, "truth-from-scabench", "-oracle", oracleFile, "-catalog", catalog, "-profile", profile, "-version", "oracle@same-sbom-linux-20260922"))
	}
	frozen, changed := truth("oracle.json", original), truth("oracle-rewritten.json", rewritten)
	digest := func(path string) string {
		return strings.TrimSpace(string(runOK(t, exitOK, "digest", "-kind", "truth", "-file", path)))
	}
	if digest(frozen) == digest(changed) {
		t.Fatal("rewriting the oracle did not change the truth version")
	}
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV2Path, "-profile", profile, "-run-key", "isolation", "-commit", "test", "-runner", "go-test"))
	obs := writeFile(t, dir, "obs.json", baseline)
	runOK(t, exitOK, "score", "-manifest", manifestV2Path, "-receipt", receipt, "-truth", frozen, "-observations", obs)
	runOK(t, exitError, "score", "-manifest", manifestV2Path, "-receipt", receipt, "-truth", changed, "-observations", obs)
	// The adapter step cannot even be handed the oracle.
	runOK(t, exitUsage, "observe-scabench", "-observations", set, "-manifest", manifestV2Path, "-profile", profile, "-engine", "grype", "-oracle", oraclePath)
}

// legacySetWithNotAffected is legacySet with every engine also reporting each not-affected relation, so
// the observations carry findings an oracle-reading adapter would treat differently. Paths are absolute,
// so the test can run from another directory.
func legacySetWithNotAffected(t *testing.T, dir string) string {
	t.Helper()
	f, err := os.Open(legacySet(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	set, err := scabench.DecodeObservationSet(f)
	if err != nil {
		t.Fatal(err)
	}
	of, err := os.Open(oraclePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = of.Close() }()
	oracle, err := scabench.DecodeOracle(of)
	if err != nil {
		t.Fatal(err)
	}
	added := 0
	for i, o := range set.Observations {
		for _, c := range oracle.Cases {
			if c.TargetID == o.TargetID && c.Truth != scabench.TruthAffected {
				set.Observations[i].Findings = append(set.Observations[i].Findings, scabench.Finding{Component: c.Component, AdvisoryID: c.AdvisoryID})
				added++
			}
		}
	}
	if added == 0 {
		t.Fatal("the oracle has no not-affected relation to report")
	}
	encoded, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs(writeFile(t, dir, "legacy-with-not-affected.json", encoded))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRevisionTwoSucceedsRevisionOne: revision 2 adds only the oracle-isolation suite, names revision 1's
// digest, and runs all three control suites.
func TestRevisionTwoSucceedsRevisionOne(t *testing.T) {
	open := func(path string) benchcore.ClosureManifest {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		m, err := benchcore.DecodeManifest(f)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	v1, v2 := open(manifestPath), open(manifestV2Path)
	if err := benchcore.ValidateSuccession(v1, v2); err != nil {
		t.Fatal(err)
	}
	var controls []benchcore.ControlSuiteResult
	if err := json.Unmarshal(runOK(t, exitOK, "controls", "-manifest", manifestV2Path), &controls); err != nil || len(controls) != 3 {
		t.Fatalf("controls = %+v, %v", controls, err)
	}
	for _, c := range controls {
		if !c.Passed {
			t.Fatalf("%s failed", c.ID)
		}
	}
}

const manifestV3Path = "../../docs/benchmarks/closure-manifest-v3.json"

// TestRevisionThreeSucceedsRevisionTwo: revision 3 names revision 2's digest, keeps every profile and
// control suite, and preregisters no comparison plan or track for the SCA profile.
func TestRevisionThreeSucceedsRevisionTwo(t *testing.T) {
	decode := func(path string) benchcore.ClosureManifest {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		m, err := benchcore.DecodeManifest(f)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	v2, v3 := decode(manifestV2Path), decode(manifestV3Path)
	if err := benchcore.ValidateSuccession(v2, v3); err != nil {
		t.Fatal(err)
	}
	p, ok := v3.Profile(profile)
	if !ok || p.Comparison != nil || p.Scorer.Version != "3" {
		t.Fatalf("profile %+v", p)
	}
	for _, e := range p.RequiredEnrollment {
		if e.Track != "" {
			t.Fatalf("revision 3 declares track %q for %s", e.Track, e.EngineID)
		}
	}
}

// TestCLIScorecardAndCompare runs the standalone report and both comparison modes over the committed
// manifest. The SCA profile is below its truth support and has no comparison plan, so the reports are
// valid and descriptive and every difference is descriptive; a missing participant makes a comparison
// incomplete and exits 3.
func TestCLIScorecardAndCompare(t *testing.T) {
	dir := t.TempDir()
	truth := writeFile(t, dir, "truth.json", runOK(t, exitOK, "truth-from-scabench", "-oracle", oraclePath, "-catalog", catalogPath, "-profile", profile, "-version", "oracle@same-sbom-linux-20260922"))
	set := legacySet(t, dir)
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV3Path, "-profile", profile, "-run-key", "c-test", "-commit", "test", "-runner", "go-test"))
	reports := map[string]string{}
	for _, engine := range []string{"owned", "grype"} {
		obs := writeFile(t, dir, engine+"-obs.json", runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestV3Path, "-profile", profile, "-engine", engine))
		args := []string{"scorecard", "-manifest", manifestV3Path, "-receipt", receipt, "-truth", truth, "-observations", obs}
		first := runOK(t, exitOK, args...)
		if again := runOK(t, exitOK, args...); !bytes.Equal(first, again) {
			t.Fatalf("%s: scorecard output is not deterministic", engine)
		}
		var r benchcore.Report
		if err := json.Unmarshal(first, &r); err != nil {
			t.Fatal(err)
		}
		if r.Scorecard.Validity.Status != "valid" || r.Assessment.Grade != benchcore.GradeDescriptive || r.Track != benchcore.TrackUndeclared || r.Performance.Status != "not_measured" {
			t.Fatalf("%s report: validity %s grade %s track %s", engine, r.Scorecard.Validity.Status, r.Assessment.Grade, r.Track)
		}
		reports[engine] = writeFile(t, dir, engine+"-report.json", first)
		md := string(runOK(t, exitOK, append(args, "-format", "markdown")...))
		for _, want := range []string{"## Evidence validity", "## Engine grade", "Grade: **descriptive**", "## Accuracy and coverage", r.ID} {
			if !strings.Contains(md, want) {
				t.Fatalf("%s markdown lacks %q", engine, want)
			}
		}
	}

	var c benchcore.Comparison
	out := runOK(t, exitOK, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype", reports["owned"], reports["grype"])
	if err := json.Unmarshal(out, &c); err != nil {
		t.Fatal(err)
	}
	if c.Status != benchcore.ComparisonComplete || len(c.Differences) != 4 {
		t.Fatalf("comparison %s with %d differences", c.Status, len(c.Differences))
	}
	for _, d := range c.Differences {
		if d.Decision != benchcore.DecisionDescriptiveOnly {
			t.Fatalf("difference %+v on a profile without a plan", d)
		}
	}

	out = runOK(t, exitIncomplete, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype,trivy", reports["grype"], reports["owned"])
	if err := json.Unmarshal(out, &c); err != nil {
		t.Fatal(err)
	}
	if c.Status != benchcore.ComparisonIncomplete || c.Participants[2].Label != "trivy" || c.Participants[2].Status != benchcore.ParticipantMissing {
		t.Fatalf("incomplete comparison %+v", c.Participants)
	}
	md := string(runOK(t, exitIncomplete, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype,trivy", "-format", "markdown", reports["owned"], reports["grype"]))
	if !strings.Contains(md, "Status: **incomplete**") || !strings.Contains(md, "| trivy | missing |") {
		t.Fatalf("markdown comparison:\n%s", md)
	}

	runOK(t, exitIncomplete, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "regression", "-baseline", reports["owned"])
	runOK(t, exitUsage, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "regression", "-baseline", reports["owned"], reports["grype"])
	runOK(t, exitUsage, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "ranking")
	runOK(t, exitUsage, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype", "-candidate", reports["owned"])
	runOK(t, exitUsage, "scorecard", "-manifest", manifestV3Path, "-receipt", receipt, "-truth", truth, "-observations", reports["owned"], "-format", "xml")
	runOK(t, exitUsage, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned", reports["owned"])
	runOK(t, exitUsage, "compare", "-manifest", manifestV3Path, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype", reports["owned"], reports["grype"])
	// A report bound to another revision is rejected, never silently dropped.
	other := writeFile(t, dir, "v2-receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV2Path, "-profile", profile, "-run-key", "c-test", "-commit", "test", "-runner", "go-test"))
	obs := filepath.Join(dir, "owned-obs.json")
	v2Report := writeFile(t, dir, "owned-v2-report.json", runOK(t, exitOK, "scorecard", "-manifest", manifestV2Path, "-receipt", other, "-truth", truth, "-observations", obs))
	out = runOK(t, exitIncomplete, "compare", "-manifest", manifestV3Path, "-truth", truth, "-profile", profile, "-mode", "multi-engine", "-engines", "owned,grype", v2Report, reports["grype"])
	if err := json.Unmarshal(out, &c); err != nil {
		t.Fatal(err)
	}
	if c.Participants[1].Label != "owned" || c.Participants[1].Status != benchcore.ParticipantRejected {
		t.Fatalf("a report bound to revision 2: %+v", c.Participants)
	}
}
