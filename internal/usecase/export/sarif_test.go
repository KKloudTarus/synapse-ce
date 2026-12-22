package export

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// firstPartyFindings mixes the three first-party kinds (SAST/secret/misconfig) that carry a
// "<kind>:<ruleID>:<file>:<line>" dedup key with an SCA vuln that carries "vuln:...".
func firstPartyFindings() []finding.Finding {
	return []finding.Finding{
		{ID: "s1", Title: "MD5 is a weak hash (app/crypto.go:42)", Severity: shared.SeverityHigh, Status: finding.StatusOpen, Kind: finding.KindSAST, DedupKey: "sast:weak-crypto-md5:app/crypto.go:42"},
		{ID: "k1", Title: "Container runs as root (deploy/pod.yaml:17)", Severity: shared.SeverityMedium, Status: finding.StatusOpen, Kind: finding.KindMisconfig, DedupKey: "misconfig:kubernetes-no-run-as-non-root:deploy/pod.yaml:17"},
		{ID: "x1", Title: "AWS key in source (src/config.ts:8)", Severity: shared.SeverityCritical, Status: finding.StatusOpen, Kind: finding.KindSecret, DedupKey: "secret:aws-access-key:src/config.ts:8"},
		{ID: "v1", Title: "CVE-2020-7471 in django@2.2.0", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2020-7471:django:2.2.0"},
	}
}

// demoManifests resolves the sample SCA finding's component to the manifest that declares it.
func demoManifests(f finding.Finding) string {
	if f.DedupKey == "vuln:CVE-2020-7471:django:2.2.0" {
		return "requirements.txt"
	}
	return ""
}

func TestSARIFPhysicalLocationForFirstParty(t *testing.T) {
	log := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{Manifest: demoManifests})
	byRule := map[string]SARIFResult{}
	for _, r := range log.Runs[0].Results {
		byRule[r.RuleID] = r
	}

	// SAST/secret/misconfig -> physical file:line, rule id is the ENGINE rule id (not the whole dedup key).
	cases := []struct {
		rule, uri string
		line      int
		level     string
	}{
		{"weak-crypto-md5", "app/crypto.go", 42, "error"},                   // high -> error
		{"kubernetes-no-run-as-non-root", "deploy/pod.yaml", 17, "warning"}, // medium -> warning
		{"aws-access-key", "src/config.ts", 8, "error"},                     // critical -> error
	}
	for _, c := range cases {
		r, ok := byRule[c.rule]
		if !ok {
			t.Fatalf("missing result for rule %q; rules present: %v", c.rule, keysOf(byRule))
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation == nil {
			t.Fatalf("rule %q: want one physical location, got %+v", c.rule, r.Locations)
		}
		phys := r.Locations[0].PhysicalLocation
		if phys.ArtifactLocation.URI != c.uri {
			t.Errorf("rule %q: uri = %q, want %q", c.rule, phys.ArtifactLocation.URI, c.uri)
		}
		if phys.Region == nil || phys.Region.StartLine != c.line {
			t.Errorf("rule %q: region = %+v, want startLine %d", c.rule, phys.Region, c.line)
		}
		if r.Level != c.level {
			t.Errorf("rule %q: level = %q, want %q", c.rule, r.Level, c.level)
		}
		if r.Locations[0].LogicalLocations != nil {
			t.Errorf("rule %q: first-party finding must not carry a logical (module) location", c.rule)
		}
	}

	// The SCA vuln points at the manifest (physical) so a code-scanning UI can annotate it, and keeps
	// the module as a companion logical location.
	v, ok := byRule["CVE-2020-7471"]
	if !ok {
		t.Fatal("missing SCA result")
	}
	if len(v.Locations) != 1 || v.Locations[0].PhysicalLocation == nil {
		t.Fatalf("SCA finding should carry a manifest physical location: %+v", v.Locations)
	}
	if v.Locations[0].PhysicalLocation.ArtifactLocation.URI != "requirements.txt" {
		t.Errorf("SCA manifest uri = %q, want requirements.txt", v.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if v.Locations[0].LogicalLocations[0].Name != "django@2.2.0" {
		t.Errorf("SCA module location = %+v", v.Locations[0].LogicalLocations)
	}
}

// TestSARIFNoLogicalOnlyLocation guards the GitHub-ingestion invariant: a result must never carry a
// location that has only a logicalLocation (GitHub rejects the whole file with "expected a physical
// location"). Without a manifest resolver, an SCA finding therefore gets NO location, not a logical-only one.
func TestSARIFColonRuleKeyUsesStructuredIdentity(t *testing.T) {
	f := finding.Finding{
		ID:             "text-1",
		Title:          "Bidirectional Unicode control character",
		Severity:       shared.SeverityHigh,
		Status:         finding.StatusOpen,
		Kind:           finding.KindSAST,
		RuleKey:        "text:bidi-unicode",
		SourceLocation: &finding.SourceLocation{File: "src/app.go", StartLine: 42, EndLine: 42},
		DedupKey:       "cq:sast:text:bidi-unicode:src/app.go:42",
	}

	log := buildSARIF([]finding.Finding{f}, "v9", SARIFOptions{})
	if len(log.Runs[0].Tool.Driver.Rules) != 1 || log.Runs[0].Tool.Driver.Rules[0].ID != f.RuleKey {
		t.Fatalf("driver rules = %+v, want rule %q", log.Runs[0].Tool.Driver.Rules, f.RuleKey)
	}
	result := log.Runs[0].Results[0]
	if result.RuleID != f.RuleKey {
		t.Errorf("result ruleId = %q, want %q", result.RuleID, f.RuleKey)
	}
	if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
		t.Fatalf("locations = %+v, want one physical location", result.Locations)
	}
	physical := result.Locations[0].PhysicalLocation
	if physical.ArtifactLocation.URI != f.SourceLocation.File {
		t.Errorf("uri = %q, want %q", physical.ArtifactLocation.URI, f.SourceLocation.File)
	}
	if physical.Region == nil || physical.Region.StartLine != f.SourceLocation.StartLine {
		t.Errorf("region = %+v, want startLine %d", physical.Region, f.SourceLocation.StartLine)
	}
}

func TestSARIFStructuredRuleUsesValidatedLegacyLocation(t *testing.T) {
	f := finding.Finding{
		ID:       "stored-text",
		Title:    "Stored Text finding",
		Severity: shared.SeverityHigh,
		Status:   finding.StatusOpen,
		Kind:     finding.KindSAST,
		RuleKey:  "text:bidi-unicode",
		DedupKey: "cq:sast:text:bidi-unicode:src/app.go:42",
	}

	result := buildSARIF([]finding.Finding{f}, "v9", SARIFOptions{}).Runs[0].Results[0]
	if result.RuleID != f.RuleKey {
		t.Errorf("ruleId = %q, want %q", result.RuleID, f.RuleKey)
	}
	if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
		t.Fatalf("locations = %+v, want one physical location", result.Locations)
	}
	physical := result.Locations[0].PhysicalLocation
	if physical.ArtifactLocation.URI != "src/app.go" || physical.Region == nil || physical.Region.StartLine != 42 {
		t.Errorf("physical location = %+v, want src/app.go:42", physical)
	}
}

func TestSARIFInvalidStructuredLocationDoesNotParseDedup(t *testing.T) {
	for _, dedupKey := range []string{
		"cq:sast:text:bidi-unicode:src/app.go:7",
		"sast:ai:judgment-anchor",
		"vuln:CVE-2020-7471:django:2.2.0",
	} {
		t.Run(dedupKey, func(t *testing.T) {
			f := finding.Finding{
				ID:                "structured",
				Title:             "Structured finding",
				Severity:          shared.SeverityHigh,
				Status:            finding.StatusOpen,
				Kind:              finding.KindSAST,
				RuleKey:           "text:bidi-unicode",
				SourceLocation:    &finding.SourceLocation{File: "../outside.go", StartLine: 99, EndLine: 99},
				DedupKey:          dedupKey,
				ClassReachability: "reachable",
			}

			result := buildSARIF([]finding.Finding{f}, "v9", SARIFOptions{
				Manifest: func(finding.Finding) string { return "requirements.txt" },
				Fix:      func(finding.Finding) string { return "9.9.9" },
			}).Runs[0].Results[0]
			if result.RuleID != f.RuleKey {
				t.Errorf("ruleId = %q, want %q", result.RuleID, f.RuleKey)
			}
			if len(result.Locations) != 0 {
				t.Errorf("locations = %+v, want none for invalid structured location", result.Locations)
			}
			if _, ok := result.Properties["fixedVersion"]; ok {
				t.Errorf("structured finding inherited dependency fix: %+v", result.Properties)
			}
			if _, ok := result.Properties["componentReachability"]; ok {
				t.Errorf("structured finding inherited dependency reachability: %+v", result.Properties)
			}
		})
	}
}

func TestSARIFRejectsInvalidManifestLocation(t *testing.T) {
	log := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{Manifest: func(finding.Finding) string { return "../outside.lock" }})
	for _, result := range log.Runs[0].Results {
		if result.RuleID == "CVE-2020-7471" && len(result.Locations) != 0 {
			t.Errorf("invalid manifest produced locations: %+v", result.Locations)
		}
	}
}

func TestSARIFNoLogicalOnlyLocation(t *testing.T) {
	log := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{}) // no manifest resolver
	for _, r := range log.Runs[0].Results {
		for _, loc := range r.Locations {
			if loc.PhysicalLocation == nil {
				t.Errorf("result %q has a location without a physicalLocation: %+v", r.RuleID, loc)
			}
		}
	}
	// The SCA finding specifically must end up with zero locations here.
	for _, r := range log.Runs[0].Results {
		if r.RuleID == "CVE-2020-7471" && len(r.Locations) != 0 {
			t.Errorf("SCA finding with no known manifest should have no location, got %+v", r.Locations)
		}
	}
}

func TestSARIFRunPropertiesPreserveResults(t *testing.T) {
	findings := firstPartyFindings()
	before := buildSARIF(findings, "v9", SARIFOptions{}).Runs[0]
	after := buildSARIF(findings, "v9", SARIFOptions{RunProperties: map[string]any{"synapse.astCoverage": []string{"completed"}}}).Runs[0]
	if before.Properties != nil || after.Properties["synapse.astCoverage"] == nil {
		t.Fatal("run properties must be opt-in")
	}
	after.Properties = nil
	if !reflect.DeepEqual(before, after) {
		t.Fatal("run properties changed rules, findings, locations or fingerprints")
	}
}

func TestMarshalSARIFValidJSON(t *testing.T) {
	out, err := MarshalSARIF(firstPartyFindings(), "v9", SARIFOptions{})
	if err != nil {
		t.Fatalf("MarshalSARIF: %v", err)
	}
	// Must be valid JSON with the SARIF header a GitHub uploader keys on.
	var log SARIFLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if log.Version != "2.1.0" || log.Schema == "" {
		t.Errorf("bad SARIF header: version=%q schema=%q", log.Version, log.Schema)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 4 {
		t.Fatalf("want 1 run with 4 results, got %d run(s)", len(log.Runs))
	}
	// A physical-location result must serialize startLine >= 1 (SARIF requires it).
	for _, r := range log.Runs[0].Results {
		if p := firstNonNilPhysical(r.Locations); p != nil && p.Region != nil && p.Region.StartLine < 1 {
			t.Errorf("result %q has invalid startLine %d", r.RuleID, p.Region.StartLine)
		}
	}
}

func TestSARIFAIGateExemptionRetainsAndAnnotatesFinding(t *testing.T) {
	findings := firstPartyFindings()
	exemptKey := "misconfig:kubernetes-no-run-as-non-root:deploy/pod.yaml:17"
	exemption := ports.AIGateExemption{
		DedupKey: exemptKey, PolicyVersion: "fp-gate-v3", PolicyReason: "verified_consensus",
	}
	resolver := func(item finding.Finding) (ports.AIGateExemption, bool) {
		return exemption, item.DedupKey == exemptKey
	}

	log := buildSARIF(findings, "v9", SARIFOptions{AIGateExemption: resolver})
	if len(log.Runs[0].Results) != len(findings) {
		t.Fatalf("AI gate exemption removed a result: got %d, want %d", len(log.Runs[0].Results), len(findings))
	}
	for _, result := range log.Runs[0].Results {
		if result.RuleID != "kubernetes-no-run-as-non-root" {
			if len(result.Suppressions) != 0 {
				t.Errorf("unexempted result %q has suppression: %+v", result.RuleID, result.Suppressions)
			}
			if _, exists := result.Properties["synapse.aiGateExempt"]; exists {
				t.Errorf("unexempted result %q has AI exemption properties: %+v", result.RuleID, result.Properties)
			}
			continue
		}
		if len(result.Suppressions) != 1 {
			t.Fatalf("exempted result suppressions = %+v, want one", result.Suppressions)
		}
		suppression := result.Suppressions[0]
		if suppression.Kind != "external" || suppression.Status != "accepted" ||
			suppression.Justification != "Synapse AI gate exemption: policy=fp-gate-v3; reason=verified_consensus" {
			t.Errorf("suppression = %+v", suppression)
		}
		if result.Properties["synapse.aiGateExempt"] != true ||
			result.Properties["synapse.aiPolicyVersion"] != "fp-gate-v3" ||
			result.Properties["synapse.aiPolicyReason"] != "verified_consensus" {
			t.Errorf("AI exemption properties = %+v", result.Properties)
		}
	}

	first, err := MarshalSARIF(findings, "v9", SARIFOptions{AIGateExemption: resolver})
	if err != nil {
		t.Fatal(err)
	}
	second, err := MarshalSARIF(findings, "v9", SARIFOptions{AIGateExemption: resolver})
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("AI exemption serialization is not deterministic")
	}
}

func TestSARIFAIGateExemptionRejectsIncompleteOrMismatchedMetadata(t *testing.T) {
	findingItem := firstPartyFindings()[1]
	tests := []struct {
		name string
		meta ports.AIGateExemption
	}{
		{name: "mismatched finding", meta: ports.AIGateExemption{DedupKey: "other", PolicyVersion: "fp-gate-v3", PolicyReason: "verified_consensus"}},
		{name: "missing policy version", meta: ports.AIGateExemption{DedupKey: findingItem.DedupKey, PolicyReason: "verified_consensus"}},
		{name: "missing policy reason", meta: ports.AIGateExemption{DedupKey: findingItem.DedupKey, PolicyVersion: "fp-gate-v3"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := buildSARIF([]finding.Finding{findingItem}, "v9", SARIFOptions{
				AIGateExemption: func(finding.Finding) (ports.AIGateExemption, bool) { return test.meta, true },
			}).Runs[0].Results[0]
			if len(result.Suppressions) != 0 {
				t.Errorf("invalid metadata produced suppression: %+v", result.Suppressions)
			}
			if _, exists := result.Properties["synapse.aiGateExempt"]; exists {
				t.Errorf("invalid metadata produced marker properties: %+v", result.Properties)
			}
		})
	}
}

func TestFirstPartyLocParsing(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		wantOK bool
		rule   string
		file   string
		line   int
	}{
		{"sast", "sast:weak-crypto-md5:app/main.go:42", true, "weak-crypto-md5", "app/main.go", 42},
		{"secret", "secret:aws-key:a/b/c.env:3", true, "aws-key", "a/b/c.env", 3},
		{"misconfig", "misconfig:dockerfile-run-sudo:Dockerfile:5", true, "dockerfile-run-sudo", "Dockerfile", 5},
		{"code-quality", "cq:quality:quality-todo:app/main.go:6", true, "quality-todo", "app/main.go", 6},
		{"code-quality-sast", "cq:sast:weak-crypto-md5:app/main.go:42", true, "weak-crypto-md5", "app/main.go", 42},
		{"path-with-colon", "sast:rule:weird:path.go:7", true, "rule", "weird:path.go", 7},
		{"absolute-path", "sast:rule:/etc/passwd:7", false, "", "", 0},
		{"traversal-path", "sast:rule:../secret.go:7", false, "", "", 0},
		{"windows-path", `sast:rule:C:\\Users\\alice\\secret.go:7`, false, "", "", 0},
		{"sca-vuln", "vuln:CVE-2020-7471:django:2.2.0", false, "", "", 0},
		{"license", "license:GPL-3.0-only", false, "", "", 0},
		{"non-numeric-line", "sast:rule:file.go:notaline", false, "", "", 0},
		{"too-few-parts", "sast:rule", false, "", "", 0},
		{"zero-line", "sast:rule:file.go:0", false, "", "", 0},
		{"secret-history-revision", "secret:aws-key:a/b/c.env:3:history:1111111111111111111111111111111111111111", true, "aws-key", "a/b/c.env", 3},
		{"secret-history-unattributed", "secret:aws-key:a/b/c.env:3:history", true, "aws-key", "a/b/c.env", 3},
		{"secret-history-traversal", "secret:aws-key:../c.env:3:history:1111111111111111111111111111111111111111", false, "", "", 0},
		{"history-suffix-outside-secret", "sast:rule:file.go:3:history", false, "", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, file, line, ok := firstPartyLoc(tt.key)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && (rule != tt.rule || file != tt.file || line != tt.line) {
				t.Errorf("got (%q,%q,%d), want (%q,%q,%d)", rule, file, line, tt.rule, tt.file, tt.line)
			}
		})
	}
}

func TestRuleTitleStripsLocationMarker(t *testing.T) {
	tests := []struct{ in, want string }{
		{"MD5 is a weak hash (app/crypto.go:42)", "MD5 is a weak hash"},
		{"AWS key in source (src/config.ts:8)", "AWS key in source"},
		{"CVE-2020-7471 in django@2.2.0", "CVE-2020-7471 in django@2.2.0"}, // SCA: no marker, unchanged
		{"Some title (not a location)", "Some title (not a location)"},     // parenthetical without :line
		{"Weird (a:b:12)", "Weird"},                                        // path-with-colon marker
		{"No parens at all", "No parens at all"},
	}
	for _, tt := range tests {
		if got := ruleTitle(tt.in); got != tt.want {
			t.Errorf("ruleTitle(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}

	// The rule entry uses the generic title; the per-result message keeps the located one.
	log := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{})
	var found bool
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		if r.ID == "weak-crypto-md5" {
			found = true
			if r.ShortDescription.Text != "MD5 is a weak hash" {
				t.Errorf("rule shortDescription = %q, want stripped", r.ShortDescription.Text)
			}
		}
	}
	if !found {
		t.Fatal("weak-crypto-md5 rule not registered")
	}
	for _, res := range log.Runs[0].Results {
		if res.RuleID == "weak-crypto-md5" && res.Message.Text != "MD5 is a weak hash (app/crypto.go:42)" {
			t.Errorf("result message = %q, want full located title", res.Message.Text)
		}
	}
}

func TestGatedTaintSASTRuleID(t *testing.T) {
	// A gated E39 taint finding ("sast:ai:<anchor>") gets a stable rule id and no physical location,
	// rather than leaking the per-finding anchor as the rule id.
	fs := []finding.Finding{
		{ID: "t1", Title: "Command injection via tainted flow", Severity: shared.SeverityHigh, Status: finding.StatusOpen, Kind: finding.KindSAST, DedupKey: "sast:ai:pkg/handler.go.Serve"},
	}
	log := buildSARIF(fs, "v9", SARIFOptions{})
	r := log.Runs[0].Results[0]
	if r.RuleID != "synapse-taint-sast" {
		t.Errorf("gated taint rule id = %q, want synapse-taint-sast", r.RuleID)
	}
	if len(r.Locations) != 0 {
		t.Errorf("gated taint finding should carry no location, got %+v", r.Locations)
	}
}

func TestSARIFPythonTaintIncludesDeterministicCodeFlow(t *testing.T) {
	column4, column14 := 4, 14
	trace := &finding.DataFlowTrace{
		Language: "python",
		Source:   finding.SourceLocation{File: "app.py", StartLine: 3, EndLine: 3, StartColumn: &column4, EndColumn: &column4},
		Sink:     finding.SourceLocation{File: "app.py", StartLine: 4, EndLine: 4, StartColumn: &column4, EndColumn: &column4},
		Steps: []finding.SourceLocation{
			{File: "app.py", StartLine: 3, EndLine: 3, StartColumn: &column4, EndColumn: &column4},
			{File: "app.py", StartLine: 4, EndLine: 4, StartColumn: &column14, EndColumn: &column14},
			{File: "app.py", StartLine: 4, EndLine: 4, StartColumn: &column4, EndColumn: &column4},
		},
		CoverageComplete: false,
		GraphTruncated:   true,
	}
	f := finding.Finding{
		ID: "t1", Title: "Taint: python-taint-command", Severity: shared.SeverityHigh, Status: finding.StatusOpen,
		Kind: finding.KindSAST, RuleKey: "python-taint-command", DedupKey: "sast:ai:j-1", DataFlow: trace,
	}

	result := buildSARIF([]finding.Finding{f}, "v9", SARIFOptions{}).Runs[0].Results[0]
	if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil || result.Locations[0].PhysicalLocation.ArtifactLocation.URI != "app.py" || result.Locations[0].PhysicalLocation.Region.StartLine != 4 {
		t.Fatalf("primary sink location = %+v", result.Locations)
	}
	if len(result.CodeFlows) != 1 || len(result.CodeFlows[0].ThreadFlows) != 1 || len(result.CodeFlows[0].ThreadFlows[0].Locations) != 3 {
		t.Fatalf("codeFlows = %+v", result.CodeFlows)
	}
	first := result.CodeFlows[0].ThreadFlows[0].Locations[0].Location.PhysicalLocation
	if first == nil || first.ArtifactLocation.URI != "app.py" || first.Region.StartLine != 3 || first.Region.StartColumn != 5 {
		t.Fatalf("first thread-flow location = %+v", first)
	}
	if result.Properties["synapse.dataFlowLanguage"] != "python" || result.Properties["synapse.coverageComplete"] != false || result.Properties["synapse.graphTruncated"] != true {
		t.Fatalf("data-flow properties = %+v", result.Properties)
	}
	firstJSON, err := MarshalSARIF([]finding.Finding{f}, "v9", SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := MarshalSARIF([]finding.Finding{f}, "v9", SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("Python data-flow SARIF is not deterministic")
	}
	var wire map[string]any
	if err := json.Unmarshal(firstJSON, &wire); err != nil {
		t.Fatalf("code-flow SARIF JSON: %v", err)
	}
}

func TestSARIFFixedVersion(t *testing.T) {
	fix := func(f finding.Finding) string {
		if f.DedupKey == "vuln:CVE-2020-7471:django:2.2.0" {
			return "3.9.1"
		}
		return "" // the first-party findings have no fix
	}
	log := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{Fix: fix})
	byRule := map[string]SARIFResult{}
	for _, r := range log.Runs[0].Results {
		byRule[r.RuleID] = r
	}

	// The SCA vuln with a known fix carries it as a property and inline in the message.
	v := byRule["CVE-2020-7471"]
	if v.Properties["fixedVersion"] != "3.9.1" {
		t.Errorf("fixedVersion property = %v, want 3.9.1", v.Properties["fixedVersion"])
	}
	if v.Message.Text != "CVE-2020-7471 in django@2.2.0 (fixed in 3.9.1)" {
		t.Errorf("message = %q, want the fix appended", v.Message.Text)
	}

	// A finding with no fix must not carry a fixedVersion property or a mangled message.
	sast := byRule["weak-crypto-md5"]
	if _, ok := sast.Properties["fixedVersion"]; ok {
		t.Errorf("non-fixable finding should not carry fixedVersion: %+v", sast.Properties)
	}
	if sast.Message.Text != "MD5 is a weak hash (app/crypto.go:42)" {
		t.Errorf("non-fixable message must be unchanged, got %q", sast.Message.Text)
	}

	// With no Fix resolver, nothing is enriched.
	plain := buildSARIF(firstPartyFindings(), "v9", SARIFOptions{})
	for _, r := range plain.Runs[0].Results {
		if _, ok := r.Properties["fixedVersion"]; ok {
			t.Errorf("no Fix resolver, but result %q carries fixedVersion", r.RuleID)
		}
	}
}

func keysOf(m map[string]SARIFResult) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func firstNonNilPhysical(locs []SARIFLocation) *SARIFPhysicalLocation {
	for i := range locs {
		if locs[i].PhysicalLocation != nil {
			return locs[i].PhysicalLocation
		}
	}
	return nil
}
