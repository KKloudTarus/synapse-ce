package sca

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCountBelowThreshold(t *testing.T) {
	vulns := []vulnerability.Vulnerability{
		{Severity: shared.SeverityCritical}, {Severity: shared.SeverityHigh},
		{Severity: shared.SeverityMedium}, {Severity: shared.SeverityLow},
		{Severity: shared.SeverityUnknown},                   // unscored → always promoted, never "below"
		{Severity: shared.SeverityLow, Unversioned: true},    // first-party-historic → always promoted, never "below"
		{Severity: shared.SeverityMedium, Unversioned: true}, // ditto – must NOT inflate the count
	}
	// Counts must match buildFindings EXACTLY: only versioned (third-party) sub-floor vulns count.
	cases := map[shared.Severity]int{
		shared.SeverityInfo:   0, // the DEFAULT floor → nothing hidden (the "missing vulns" fix)
		shared.SeverityLow:    0,
		shared.SeverityMedium: 1, // versioned low (unversioned low/medium excluded)
		shared.SeverityHigh:   2, // versioned low + medium (unversioned excluded)
	}
	for floor, want := range cases {
		if got := countBelowThreshold(vulns, floor); got != want {
			t.Errorf("countBelowThreshold(floor=%s) = %d, want %d", floor, got, want)
		}
	}
}

func TestBuildFindings(t *testing.T) {
	res := &ScanResult{
		Vulnerabilities: []vulnerability.Vulnerability{
			{ID: "CVE-1", Component: "django", Version: "2.2.0", Severity: shared.SeverityCritical, FixedVersion: "2.2.28"},
			{ID: "CVE-2", Component: "django", Version: "2.2.0", Severity: shared.SeverityHigh},
			{ID: "CVE-3", Component: "django", Version: "2.2.0", Severity: shared.SeverityMedium},  // below threshold
			{ID: "CVE-4", Component: "django", Version: "2.2.0", Severity: shared.SeverityLow},     // below threshold
			{ID: "CVE-5", Component: "django", Version: "2.2.0", Severity: shared.SeverityUnknown}, // unscored → always promoted
		},
		Licenses: []ports.LicenseFinding{
			{License: "GPL-3.0-only", Verdict: ports.LicenseDeny, Components: []string{"copyleftlib"}},
			{License: "MIT", Verdict: ports.LicenseAllow, Components: []string{"lodash"}}, // not a finding
		},
	}
	now := time.Unix(0, 0).UTC()

	got := buildFindings("eng1", res, now, shared.SeverityHigh, false, nil)

	// critical + high + unknown vulns (3) + denied license (1) = 4; medium/low + allowed license excluded
	if len(got) != 4 {
		t.Fatalf("want 4 findings, got %d: %+v", len(got), got)
	}
	keys := map[string]bool{}
	for _, f := range got {
		keys[f.DedupKey] = true
		if f.ID == "" || f.EngagementID != "eng1" || string(f.Status) != "open" {
			t.Errorf("bad finding: %+v", f)
		}
	}
	if !keys["vuln:CVE-1:django:2.2.0"] || !keys["license:GPL-3.0-only"] {
		t.Errorf("missing expected dedup keys: %v", keys)
	}
	if !keys["vuln:CVE-5:django:2.2.0"] {
		t.Error("unknown-severity vuln must be promoted, never silently dropped")
	}
	if keys["vuln:CVE-3:django:2.2.0"] || keys["vuln:CVE-4:django:2.2.0"] {
		t.Error("medium/low vulns should be below the high threshold")
	}

	// deterministic id across calls (idempotent re-scan)
	again := buildFindings("eng1", res, now.Add(time.Hour), shared.SeverityHigh, false, nil)
	if got[0].ID != again[0].ID {
		t.Errorf("finding id not deterministic: %s vs %s", got[0].ID, again[0].ID)
	}
}

func TestBuildFindingsSetsCanonicalAdvisoryID(t *testing.T) {
	got := buildFindings("eng1", &ScanResult{Vulnerabilities: []vulnerability.Vulnerability{{
		ID: "CVE-2021-44228", Component: "log4j-core", Version: "2.14.1", Severity: shared.SeverityCritical,
	}}}, time.Unix(0, 0).UTC(), shared.SeverityInfo, false, nil)

	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	if got[0].AdvisoryID != "CVE-2021-44228" {
		t.Fatalf("AdvisoryID = %q, want canonical vulnerability identity", got[0].AdvisoryID)
	}
}

// A published fix whose order cannot be decided is named in the finding; "No fix available." stays for a
// vulnerability without one.
func TestBuildFindingsDescribesUnresolvedFix(t *testing.T) {
	for _, tc := range []struct {
		unresolved []string
		want       string
	}{
		{[]string{"1.0+abc.10"}, "Demo flaw.\nA fix is published (1.0+abc.10), but it cannot be confirmed for the installed build."},
		{nil, "Demo flaw.\nNo fix available."},
	} {
		got := buildFindings("eng1", &ScanResult{Vulnerabilities: []vulnerability.Vulnerability{{
			ID: "CVE-2099-1001", Component: "demo", Version: "1.0", Severity: shared.SeverityHigh, Description: "Demo flaw.",
			UnresolvedFixedVersions: tc.unresolved,
		}}}, time.Unix(0, 0).UTC(), shared.SeverityInfo, false, nil)
		if len(got) != 1 || got[0].Description != tc.want {
			t.Errorf("unresolved %v: findings = %+v, want description %q", tc.unresolved, got, tc.want)
		}
	}
}

func TestBuildFindingsIgnoreUnfixed(t *testing.T) {
	res := &ScanResult{
		Vulnerabilities: []vulnerability.Vulnerability{
			{ID: "CVE-1", Component: "openssl", Version: "1.1", Severity: shared.SeverityHigh, FixedVersion: "1.1.1"}, // has fix → kept
			{ID: "CVE-2", Component: "openssl", Version: "1.1", Severity: shared.SeverityHigh, FixState: "wont-fix"},  // no fix → suppressed
			{ID: "CVE-3", Component: "openssl", Version: "1.1", Severity: shared.SeverityCritical},                    // no fix → suppressed
			// edge: a source claimed "fixed" but gave no concrete version – promotion keys on
			// FixedVersion, so this is correctly treated as unfixed and suppressed (no false "has-fix").
			{ID: "CVE-4", Component: "openssl", Version: "1.1", Severity: shared.SeverityHigh, FixState: "fixed"},
		},
	}
	now := time.Unix(0, 0).UTC()

	// Floor=info so severity never hides anything; --ignore-unfixed is the only filter under test.
	got := buildFindings("eng1", res, now, shared.SeverityInfo, true, nil)
	if len(got) != 1 {
		t.Fatalf("want 1 finding (only the fixed one), got %d: %+v", len(got), got)
	}
	if got[0].DedupKey != "vuln:CVE-1:openssl:1.1" {
		t.Errorf("kept the wrong finding: %s", got[0].DedupKey)
	}
	// the three no-fix vulns (incl. the fixed-but-versionless edge) are suppressed but
	// COUNTED, never silently lost
	if n := countUnfixedSuppressed(res.Vulnerabilities, shared.SeverityInfo, true); n != 3 {
		t.Errorf("countUnfixedSuppressed = %d, want 3", n)
	}
	// without the flag, nothing is suppressed and all four promote
	if n := countUnfixedSuppressed(res.Vulnerabilities, shared.SeverityInfo, false); n != 0 {
		t.Errorf("countUnfixedSuppressed(off) = %d, want 0", n)
	}
	if all := buildFindings("eng1", res, now, shared.SeverityInfo, false, nil); len(all) != 4 {
		t.Errorf("without --ignore-unfixed want 4 findings, got %d", len(all))
	}
}

func TestAttributeImageLayers(t *testing.T) {
	img := &sbom.ImageInfo{Layers: []sbom.ImageLayer{
		{Index: 0, DiffID: "sha256:base", CreatedBy: "ADD debian rootfs"},
		{Index: 1, DiffID: "sha256:app", CreatedBy: "COPY app /app"},
	}}
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "openssl", Version: "1.1", PURL: "pkg:deb/debian/openssl@1.1", LayerID: "sha256:base"}, // OS pkg, base layer
		{Name: "lodash", Version: "4.0.0", PURL: "pkg:npm/lodash@4.0.0", LayerID: "sha256:app"},       // app pkg, app layer
	}}
	vulns := []vulnerability.Vulnerability{
		{ID: "CVE-OS", Component: "openssl", Version: "1.1"},
		{ID: "CVE-APP", Component: "lodash", Version: "4.0.0"},
		{ID: "CVE-UNATTRIBUTED", Component: "ghost", Version: "9"}, // no matching component
	}

	attributeImageLayers(img, doc, vulns)

	// The npm package marks layer 1 as the base/app boundary → layer 0 is the base image.
	if img.BaseLayerCount != 1 {
		t.Fatalf("BaseLayerCount = %d, want 1", img.BaseLayerCount)
	}
	if vulns[0].LayerIndex == nil || *vulns[0].LayerIndex != 0 || !vulns[0].InBaseImage || vulns[0].LayerCreatedBy != "ADD debian rootfs" {
		t.Errorf("OS vuln attribution wrong: %+v", vulns[0])
	}
	if vulns[1].LayerIndex == nil || *vulns[1].LayerIndex != 1 || vulns[1].InBaseImage {
		t.Errorf("app vuln should be in an application layer, not base: %+v", vulns[1])
	}
	if vulns[2].LayerIndex != nil || vulns[2].LayerID != "" || vulns[2].InBaseImage {
		t.Errorf("unattributed vuln must have nil LayerIndex + empty LayerID: %+v", vulns[2])
	}

	// layerNote prose mirrors the attribution.
	if note := layerNote(vulns[0]); note != "Image layer: 0 (base image): ADD debian rootfs" {
		t.Errorf("base layerNote = %q", note)
	}
	if note := layerNote(vulns[1]); note != "Image layer: 1 (application layer): COPY app /app" {
		t.Errorf("app layerNote = %q", note)
	}
	if note := layerNote(vulns[2]); note != "" {
		t.Errorf("unattributed layerNote should be empty, got %q", note)
	}
}

func TestAttributeImageLayersNonImage(t *testing.T) {
	// Non-image scan (img == nil): no panic, no attribution, no layer notes.
	vulns := []vulnerability.Vulnerability{{ID: "CVE-1", Component: "x", Version: "1"}}
	attributeImageLayers(nil, &sbom.SBOM{}, vulns)
	if vulns[0].LayerID != "" || layerNote(vulns[0]) != "" {
		t.Errorf("non-image scan must not attribute layers: %+v", vulns[0])
	}
}

func TestBuildFindingsSAST(t *testing.T) {
	res := &ScanResult{} // no vulns/licenses; SAST only
	now := time.Unix(0, 0).UTC()
	raws := []ports.SASTRawFinding{
		{File: "cmd/app/main.go", Line: 42, RuleID: "weak-hash-md5", CWE: "CWE-327", Severity: shared.SeverityMedium, Title: "Weak hash: MD5", Description: "use SHA-256", OWASP2025: "A04:2025 Cryptographic Failures", EntryPoint: "POST /login", Source: "password/crypto lifecycle", SourceEvidence: "line-local crypto/password lifecycle cue", Sink: "password hashing sink", SinkEvidence: "line 42: password hashing sink", ControlEvidence: "line 40: route POST /login", RouteMiddleware: "line 40: route-level authenticated middleware cue", AuthEvidence: "line 40: route-level authenticated middleware cue", Exposure: "authenticated application route", TrustBoundary: "internet/client-controlled input crosses into server-side password hashing sink", Impact: "possible weak cryptographic protection", Route: "POST /login", AuthScope: "authenticated", DataFlow: "password/crypto lifecycle -> password hashing sink via POST /login", DataFlowEvidence: "not-applicable: finding is about source/lifecycle material rather than request source-to-sink flow", DataFlowConfidence: "not-applicable", Preconditions: "no extra preconditions visible beyond the candidate source/sink path", CounterEvidence: "none observed in bounded local context", ValidationRubric: "source=present; control=present; sink=present; dataflow=not-applicable; counterevidence=none_observed", ValidationMethod: "static-code-understanding", ValidationDisposition: "reportable-static-candidate", Exploitability: "candidate", AttackPath: "attacker reaches login hashing path", Confidence: "high", SeverityRationale: "Pattern severity is medium for CWE-327."},
		{File: "internal/auth/login.go", Line: 7, RuleID: "hardcoded-aws-access-key", CWE: "CWE-798", Severity: shared.SeverityCritical, Title: "Hardcoded AWS access key id", Description: "rotate"},
		{File: "x.go", Line: 1, RuleID: "weak-hash-sha1", CWE: "CWE-327", Severity: shared.SeverityLow, Title: "low", Description: "x"},         // below threshold
		{File: "y.go", Line: 2, RuleID: "go:example-rule", CWE: "CWE-89", Severity: shared.SeverityHigh, Title: "colon test", Description: "y"}, // colon-containing rule
	}
	got := buildFindings("eng1", res, now, shared.SeverityMedium, false, raws)
	if len(got) != 3 { // Medium + Critical + High kept; Low filtered by the threshold
		t.Fatalf("want 3 SAST findings (Low filtered), got %d: %+v", len(got), got)
	}
	var md5 *finding.Finding
	for i := range got {
		if got[i].DedupKey == "sast:weak-hash-md5:cmd/app/main.go:42" {
			md5 = &got[i]
		}
	}
	if md5 == nil {
		t.Fatalf("missing the MD5 SAST finding: %+v", got)
	}
	if md5.Kind != finding.KindSAST || md5.Class != finding.ClassFirstParty || md5.CWE != "CWE-327" || md5.ProposedBy != "" {
		t.Fatalf("SAST finding fields wrong: %+v", md5)
	}
	if md5.RuleKey != "weak-hash-md5" {
		t.Fatalf("SAST finding RuleKey = %q, want 'weak-hash-md5'", md5.RuleKey)
	}
	if md5.SourceLocation == nil || md5.SourceLocation.File != "cmd/app/main.go" || md5.SourceLocation.StartLine != 42 || md5.SourceLocation.EndLine != 42 {
		t.Fatalf("SAST source location=%+v", md5.SourceLocation)
	}

	// verify the colon-containing finding
	var colon *finding.Finding
	for i := range got {
		if got[i].RuleKey == "go:example-rule" {
			colon = &got[i]
		}
	}
	if colon == nil {
		t.Fatalf("missing colon-containing finding")
	}
	if colon.DedupKey != "sast:go:example-rule:y.go:2" {
		t.Fatalf("colon-containing DedupKey wrong: %q", colon.DedupKey)
	}
	for _, want := range []string{"AppSec validation envelope", "OWASP/CWE mapping: A04:2025 Cryptographic Failures / CWE-327", "Source: password/crypto lifecycle", "Source evidence:", "Sink/control: password hashing sink", "Sink evidence:", "Control evidence:", "Route middleware:", "Auth evidence:", "Exposure: authenticated application route", "Trust boundary:", "Impact hypothesis:", "Route reachability: POST /login", "Validation receipt: static-code-understanding / reportable-static-candidate", "Preconditions/proof gaps:", "Counterevidence:", "Validation rubric:", "Dataflow:", "Dataflow evidence:", "Dataflow confidence:", "Exploitability validation:", "Attack-path calibration:", "Severity rationale:"} {
		if !strings.Contains(md5.Description, want) {
			t.Fatalf("SAST proof summary missing %q from description:\n%s", want, md5.Description)
		}
	}
	if md5.Confidence != "high" {
		t.Fatalf("SAST confidence should come from analyzer enrichment, got %+v", md5)
	}
	// deterministic SAST is UNGATED + publishable (not an AI claim)
	if md5.RequiresEvidenceGate() || !md5.CanPromote() {
		t.Errorf("deterministic SAST must be ungated + promotable: gate=%v promote=%v", md5.RequiresEvidenceGate(), md5.CanPromote())
	}
	// deterministic id across re-scans (1:1 update, never duplicate)
	again := buildFindings("eng1", res, now.Add(time.Hour), shared.SeverityMedium, false, raws)
	if md5.ID != findingID("eng1", md5.DedupKey) || again[0].ID != got[0].ID {
		t.Error("SAST finding id not deterministic")
	}
}

func TestBuildFindingsSASTKeepsNonReportableValidation(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	for _, tc := range []struct {
		name, ruleID, disposition string
	}{
		{"Ruby eval request data", "rb:eval-request-data", "needs-runtime-proof"},
		{"PHP eval usage", "php:eval-usage", "false-positive-static"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := buildFindings("eng1", &ScanResult{}, now, shared.SeverityInfo, false, []ports.SASTRawFinding{{
				File: "app/source", Line: 7, RuleID: tc.ruleID, Severity: shared.SeverityHigh,
				ValidationDisposition: tc.disposition,
			}})
			if len(findings) != 1 || findings[0].Kind != finding.KindSAST {
				t.Fatalf("findings = %+v, want one SAST finding", findings)
			}
			result := ScanResult{}
			if result.GateExemptKeys(findings)[findings[0].DedupKey] {
				t.Fatalf("non-reportable validation disposition exempted %q from the gate", tc.ruleID)
			}
		})
	}
}

func TestCodeQualityFindingsUseDistinctSASTNamespace(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	pattern := buildFindings("eng1", &ScanResult{}, now, shared.SeverityInfo, false, []ports.SASTRawFinding{{
		File: "cmd/app/main.go", Line: 42, RuleID: "weak-hash-md5", Severity: shared.SeverityHigh,
	}})[0]
	quality := buildCodeQualityFindings("eng1", []finding.Finding{{
		Kind: finding.KindSAST, RuleKey: "weak-hash-md5", Severity: shared.SeverityHigh,
		DedupKey: "cq:sast:weak-hash-md5:cmd/app/main.go:42",
	}}, now)[0]
	if pattern.DedupKey == quality.DedupKey || pattern.ID == quality.ID {
		t.Fatalf("pattern and code-quality SAST findings collided: pattern=%+v quality=%+v", pattern, quality)
	}
}

func TestBuildSecretFindings(t *testing.T) {
	raws := []ports.SecretRawFinding{
		{File: "main.go", Line: 10, RuleID: "aws-key", Severity: shared.SeverityHigh, Title: "Hardcoded key"},
	}
	now := time.Now().UTC()
	got := buildSecretFindings("eng1", raws, now, shared.SeverityMedium, true)
	if len(got) != 1 {
		t.Fatalf("want 1 secret finding, got %d", len(got))
	}
	f := got[0]
	if f.Kind != finding.KindSecret {
		t.Errorf("Kind = %q, want %q", f.Kind, finding.KindSecret)
	}
	if f.RuleKey != "aws-key" {
		t.Errorf("RuleKey = %q, want 'aws-key'", f.RuleKey)
	}
	if f.DedupKey != "secret:aws-key:main.go:10" {
		t.Errorf("DedupKey = %q, want 'secret:aws-key:main.go:10'", f.DedupKey)
	}
	if f.SourceLocation == nil || f.SourceLocation.File != "main.go" || f.SourceLocation.StartLine != 10 {
		t.Fatalf("secret source location=%+v", f.SourceLocation)
	}
}

// TestClassifyVulns_UnversionedClearsFix verifies that a vulnerability matched to a component with no
// resolvable installed version (e.g. a vendored dep whose package.json has the version stripped, like
// Next.js dist/compiled/*) is marked Unversioned and has its FixedVersion cleared — so --ignore-unfixed
// keeps it out of the actionable gate instead of matching every historical CVE for the bare name. A
// component WITH a resolvable version keeps its fix and gates normally.
func TestClassifyVulns_UnversionedClearsFix(t *testing.T) {
	doc := &sbom.SBOM{}
	vulns := []vulnerability.Vulnerability{
		{ID: "CVE-2015-8860", Component: "tar", Version: "", FixedVersion: "2.0.0", FixState: "fixed", Severity: shared.SeverityHigh},
		{ID: "CVE-2026-64642", Component: "next", Version: "16.2.10", FixedVersion: "16.2.11", FixState: "fixed", Severity: shared.SeverityHigh},
	}
	classifyVulns(doc, vulns)

	// Unversioned dep: fix cleared, so ignore-unfixed drops it from the gate.
	if !vulns[0].Unversioned {
		t.Errorf("tar (empty version) should be Unversioned")
	}
	if vulns[0].FixedVersion != "" {
		t.Errorf("tar FixedVersion should be cleared (unconfirmable), got %q", vulns[0].FixedVersion)
	}
	if vulns[0].FixState == "fixed" {
		t.Errorf("tar FixState should not remain %q for an unversioned match", vulns[0].FixState)
	}
	// Resolved-version dep: keeps its real fix and gates.
	if vulns[1].Unversioned {
		t.Errorf("next@16.2.10 should NOT be Unversioned")
	}
	if vulns[1].FixedVersion != "16.2.11" {
		t.Errorf("next FixedVersion should be preserved, got %q", vulns[1].FixedVersion)
	}
}

func TestClassifyVulns_GraphScopeDowngradesProvidedOnlyTransitive(t *testing.T) {
	// A Maven-style graph: a direct compile dep pulls in a compile transitive AND a provided-only transitive.
	// The provided-only one is reachable from the root only through a provided edge, so classifyVulns must
	// downgrade its scope below production even though its component scope reads production.
	starter := "pkg:maven/org.springframework.boot/spring-boot-starter@2.7.5"
	snake := "pkg:maven/org.yaml/snakeyaml@1.30"
	tomcat := "pkg:maven/org.apache.tomcat/tomcat-embed-el@9.0.68"
	doc := &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "org.springframework.boot:spring-boot-starter", Version: "2.7.5", PURL: starter, Scope: sbom.ScopeProduction},
			{Name: "org.yaml:snakeyaml", Version: "1.30", PURL: snake, Scope: sbom.ScopeProduction},
			{Name: "org.apache.tomcat:tomcat-embed-el", Version: "9.0.68", PURL: tomcat, Scope: sbom.ScopeProduction},
		},
		Dependencies: []sbom.Dependency{
			{Ref: starter, DependsOn: []string{snake}, Scope: "compile"},
			{Ref: starter, DependsOn: []string{tomcat}, Scope: "provided"},
		},
	}
	vulns := []vulnerability.Vulnerability{
		{ID: "CVE-A", Component: "org.yaml:snakeyaml", Version: "1.30", Severity: shared.SeverityHigh},
		{ID: "CVE-B", Component: "org.apache.tomcat:tomcat-embed-el", Version: "9.0.68", Severity: shared.SeverityHigh},
	}
	classifyVulns(doc, vulns)

	if vulns[0].Scope != sbom.ScopeProduction {
		t.Errorf("compile-path snakeyaml must stay production, got %q", vulns[0].Scope)
	}
	if vulns[1].Scope == sbom.ScopeProduction {
		t.Errorf("provided-only tomcat-embed-el must be downgraded below production, got %q", vulns[1].Scope)
	}
}

// D3.8: attachDependencyPaths routes the minimal-upgrade set through the remediation solver, and
// buildFindings surfaces it on the finding as DirectBumps. web@2.0 (direct) -> vulnlib@1.0 (transitive,
// vulnerable): the one bump to remove the vuln is web@2.0.
func TestBuildFindingsSurfacesDirectBumps(t *testing.T) {
	doc := &sbom.SBOM{
		Components: []sbom.Component{{Name: "web", Version: "2.0"}, {Name: "vulnlib", Version: "1.0"}},
		Dependencies: []sbom.Dependency{
			{Ref: "web@2.0", DependsOn: []string{"vulnlib@1.0"}},
			{Ref: "vulnlib@1.0"},
		},
	}
	vulns := []vulnerability.Vulnerability{
		{ID: "CVE-X", Component: "vulnlib", Version: "1.0", Severity: shared.SeverityHigh, FixedVersion: "1.1"},
	}
	attachDependencyPaths(doc, vulns) // populates Introducers via remediation.Solve (D3.8)
	if got := strings.Join(vulns[0].Introducers, ","); got != "web@2.0" {
		t.Fatalf("attachDependencyPaths must route through the solver and set Introducers=[web@2.0], got %q", got)
	}

	res := &ScanResult{SBOM: doc, Vulnerabilities: vulns}
	got := buildFindings("eng1", res, time.Unix(0, 0).UTC(), shared.SeverityHigh, false, nil)
	var found bool
	for _, f := range got {
		if f.DedupKey == "vuln:CVE-X:vulnlib:1.0" {
			found = true
			if b := strings.Join(f.DirectBumps, ","); b != "web@2.0" {
				t.Errorf("finding must surface DirectBumps=[web@2.0], got %q", b)
			}
		}
	}
	if !found {
		t.Fatal("the vulnlib finding must be produced")
	}
}

// A directly-declared vulnerable dependency bumps itself; a first-party/no-graph finding has no bumps.
func TestBuildFindingsDirectBumpsEdgeCases(t *testing.T) {
	// vulnlib is itself a direct (top-level) dependency: the bump is itself.
	doc := &sbom.SBOM{
		Components:   []sbom.Component{{Name: "vulnlib", Version: "1.0"}},
		Dependencies: []sbom.Dependency{{Ref: "vulnlib@1.0"}},
	}
	vulns := []vulnerability.Vulnerability{{ID: "CVE-Y", Component: "vulnlib", Version: "1.0", Severity: shared.SeverityHigh}}
	attachDependencyPaths(doc, vulns)
	if got := strings.Join(vulns[0].Introducers, ","); got != "vulnlib@1.0" {
		t.Errorf("a direct vuln must bump itself, got %q", got)
	}
	// No SBOM/graph: DirectBumps stays empty (no crash).
	resNoGraph := &ScanResult{Vulnerabilities: []vulnerability.Vulnerability{{ID: "CVE-Z", Component: "x", Version: "1", Severity: shared.SeverityHigh}}}
	for _, f := range buildFindings("eng1", resNoGraph, time.Unix(0, 0).UTC(), shared.SeverityHigh, false, nil) {
		if len(f.DirectBumps) != 0 {
			t.Errorf("a finding with no resolved graph must have no DirectBumps, got %v", f.DirectBumps)
		}
	}
}

// D1.3: the public-exploit signal is surfaced on the finding from the vulnerability.
func TestBuildFindingsSurfacesPublicExploit(t *testing.T) {
	res := &ScanResult{Vulnerabilities: []vulnerability.Vulnerability{
		{ID: "CVE-E", Component: "x", Version: "1", Severity: shared.SeverityHigh, PublicExploit: true, EPSSPercentile: 0.98},
		{ID: "CVE-N", Component: "y", Version: "1", Severity: shared.SeverityHigh},
	}}
	got := buildFindings("eng1", res, time.Unix(0, 0).UTC(), shared.SeverityHigh, false, nil)
	byKey := map[string]finding.Finding{}
	for _, f := range got {
		byKey[f.DedupKey] = f
	}
	if !byKey["vuln:CVE-E:x:1"].PublicExploit {
		t.Error("a vuln with a public exploit must surface PublicExploit on the finding")
	}
	if byKey["vuln:CVE-N:y:1"].PublicExploit {
		t.Error("a vuln without a public exploit must not set PublicExploit")
	}
	// D1.3: the EPSS percentile is surfaced on the finding as a triage rank.
	if byKey["vuln:CVE-E:x:1"].EPSSPercentile != 0.98 {
		t.Errorf("the EPSS percentile must surface on the finding, got %v", byKey["vuln:CVE-E:x:1"].EPSSPercentile)
	}
	if byKey["vuln:CVE-N:y:1"].EPSSPercentile != 0 {
		t.Error("a vuln without an EPSS percentile must leave it 0")
	}
}

// jvmReachRoots (D4.8): the JVM tagger scans the build tree plus, for an image target, the extracted
// rootfs — de-duplicated and empty-filtered. A source target (no rootfs) yields just the build dir.
func TestJVMReachRoots(t *testing.T) {
	cases := []struct {
		name, dir, rootfs string
		want              []string
	}{
		{"source only", "/ws", "", []string{"/ws"}},
		{"image dir + rootfs", "/oci", "/rootfs", []string{"/oci", "/rootfs"}},
		{"identical deduped", "/ws", "/ws", []string{"/ws"}},
		{"blank dir keeps rootfs", "", "/rootfs", []string{"/rootfs"}},
		{"both blank", "  ", "", nil},
		{"rootfs whitespace-trims to dir", "/ws", " /ws ", []string{"/ws"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := jvmReachRoots(tc.dir, tc.rootfs)
			if len(got) != len(tc.want) {
				t.Fatalf("jvmReachRoots(%q,%q) = %v, want %v", tc.dir, tc.rootfs, got, tc.want)
			}
			for i := range got {
				if strings.TrimSpace(got[i]) != strings.TrimSpace(tc.want[i]) {
					t.Errorf("jvmReachRoots(%q,%q)[%d] = %q, want %q", tc.dir, tc.rootfs, i, got[i], tc.want[i])
				}
			}
		})
	}
}

// A leaked credential is ONE thing to rotate however many commits carry it, so every git-history sighting of
// the same credential collapses into one finding whose description carries the spread. Keying each sighting
// separately turned 50 leaked credentials in one live repository into 581 rows.
func TestBuildSecretFindingsCollapsesHistorySightingsOfOneCredential(t *testing.T) {
	now := time.Now().UTC()
	raws := []ports.SecretRawFinding{
		{File: "config/app.yml", Line: 12, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", FromHistory: true, Fingerprint: "fp-one",
			Commit: "aaaaaaaaaaaa", FirstSeen: "2024-03-02T00:00:00Z"},
		{File: "config/app.yml", Line: 40, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", FromHistory: true, Fingerprint: "fp-one",
			Commit: "bbbbbbbbbbbb", FirstSeen: "2024-01-05T00:00:00Z"},
		{File: "deploy/values.yml", Line: 7, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", FromHistory: true, Fingerprint: "fp-one",
			Commit: "cccccccccccc", FirstSeen: "2024-06-09T00:00:00Z"},
		// A DIFFERENT credential stays its own finding.
		{File: "config/app.yml", Line: 13, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "def***uvw", FromHistory: true, Fingerprint: "fp-two",
			Commit: "aaaaaaaaaaaa"},
	}
	got := buildSecretFindings("eng1", raws, now, shared.SeverityLow, false)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings (one per credential), got %d: %+v", len(got), got)
	}
	first := got[0]
	if !strings.Contains(first.Description, "appears 3 times") {
		t.Errorf("description should state the occurrence count, got %q", first.Description)
	}
	if !strings.Contains(first.Description, "across 2 files") {
		t.Errorf("description should state the file spread, got %q", first.Description)
	}
	if !strings.Contains(first.Description, "in 3 commits") {
		t.Errorf("description should state the commit spread, got %q", first.Description)
	}
	// The EARLIEST sighting is what tells an operator how long the value has been exposed.
	if !strings.Contains(first.Description, "Earliest sighting: 2024-01-05T00:00:00Z") {
		t.Errorf("description should carry the earliest sighting, got %q", first.Description)
	}
	// The representative is the EARLIEST sighting, so the key is canonical rather than scan-order dependent,
	// and it carries no digest of the credential: a dedup key ships in exports.
	if first.DedupKey != "secret:generic-secret:config/app.yml:40:history:bbbbbbbbbbbb" {
		t.Errorf("the earliest sighting must be the representative, got %q", first.DedupKey)
	}
	if strings.Contains(first.DedupKey, "fp-one") {
		t.Errorf("the dedup key must not carry the credential fingerprint: %q", first.DedupKey)
	}
	if got[1].DedupKey == first.DedupKey {
		t.Errorf("a different credential must key separately, got %q", got[1].DedupKey)
	}
}

// A working-tree hit is a LINE TO EDIT, so two locations stay two findings even when the value is identical.
func TestBuildSecretFindingsKeepsWorkingTreeLocationsSeparate(t *testing.T) {
	now := time.Now().UTC()
	raws := []ports.SecretRawFinding{
		{File: "a.yml", Line: 1, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", Fingerprint: "fp-one"},
		{File: "b.yml", Line: 2, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", Fingerprint: "fp-one"},
	}
	got := buildSecretFindings("eng1", raws, now, shared.SeverityLow, false)
	if len(got) != 2 {
		t.Fatalf("two working-tree locations must stay two findings, got %d", len(got))
	}
	for _, f := range got {
		if strings.Contains(f.Description, "appears") {
			t.Errorf("a working-tree finding must carry no history spread: %q", f.Description)
		}
	}
}

// A history hit whose commit attribution could not be resolved has no fingerprint only if the detector
// produced none; with a fingerprint it still collapses, and the spread text is omitted for a single sighting.
func TestBuildSecretFindingsSingleHistorySightingHasNoSpreadNoise(t *testing.T) {
	now := time.Now().UTC()
	raws := []ports.SecretRawFinding{
		{File: "a.yml", Line: 1, RuleID: "generic-secret", Category: "Generic", Title: "Hardcoded secret",
			Severity: shared.SeverityMedium, Match: "abc***xyz", FromHistory: true, Fingerprint: "fp-one"},
	}
	got := buildSecretFindings("eng1", raws, now, shared.SeverityLow, false)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if strings.Contains(got[0].Description, "appears") {
		t.Errorf("a single sighting needs no spread sentence: %q", got[0].Description)
	}
}

// The representative must not depend on the order the scanner happened to walk the history, or the dedup key
// churns between scans and a finding's triage state is lost.
func TestGroupHistorySightingsRepresentativeIsOrderIndependent(t *testing.T) {
	a := ports.SecretRawFinding{File: "z.yml", Line: 9, RuleID: "generic-secret", FromHistory: true,
		Fingerprint: "fp", Commit: "cccc", FirstSeen: "2025-05-05T00:00:00Z"}
	b := ports.SecretRawFinding{File: "a.yml", Line: 1, RuleID: "generic-secret", FromHistory: true,
		Fingerprint: "fp", Commit: "aaaa", FirstSeen: "2024-01-01T00:00:00Z"}
	c := ports.SecretRawFinding{File: "m.yml", Line: 5, RuleID: "generic-secret", FromHistory: true,
		Fingerprint: "fp", Commit: "bbbb", FirstSeen: "2024-09-09T00:00:00Z"}

	want := ""
	for _, order := range [][]ports.SecretRawFinding{{a, b, c}, {c, b, a}, {b, c, a}, {a, c, b}} {
		spreads, skip := groupHistorySightings(order)
		var rep ports.SecretRawFinding
		n := 0
		for i, sr := range order {
			if skip[i] {
				continue
			}
			rep = sr
			n++
			if got := spreads[i].occurrences; got != 3 {
				t.Errorf("occurrences = %d, want 3", got)
			}
			if got := spreads[i].firstSeen; got != "2024-01-01T00:00:00Z" {
				t.Errorf("firstSeen = %q, want the earliest", got)
			}
		}
		if n != 1 {
			t.Fatalf("expected exactly one representative, got %d", n)
		}
		key := rep.Commit + ":" + rep.File
		if want == "" {
			want = key
		}
		if key != want {
			t.Errorf("representative changed with input order: got %q, want %q", key, want)
		}
	}
	if want != "aaaa:a.yml" {
		t.Errorf("the earliest-dated sighting must be the representative, got %q", want)
	}
}

// A sighting with no resolved date cannot be placed in time, so an attributed one is preferred.
func TestGroupHistorySightingsPrefersAttributedSighting(t *testing.T) {
	unattributed := ports.SecretRawFinding{File: "a.yml", Line: 1, RuleID: "generic-secret", FromHistory: true, Fingerprint: "fp"}
	attributed := ports.SecretRawFinding{File: "z.yml", Line: 9, RuleID: "generic-secret", FromHistory: true,
		Fingerprint: "fp", Commit: "dddd", FirstSeen: "2024-02-02T00:00:00Z"}
	order := []ports.SecretRawFinding{unattributed, attributed}
	_, skip := groupHistorySightings(order)
	if !skip[0] || skip[1] {
		t.Errorf("the attributed sighting must represent the leak; skip=%v", skip)
	}
}
