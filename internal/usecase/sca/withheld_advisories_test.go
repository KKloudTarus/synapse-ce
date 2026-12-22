package sca

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// withheldSource is a detection source that finds nothing and reports fixed withheld-record notices.
type withheldSource struct {
	notices []ports.WithheldAdvisoryNotice
	err     error
}

func (withheldSource) Name() string { return "advisory-store" }
func (withheldSource) Scan(context.Context, *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	return nil, nil
}
func (w withheldSource) WithheldAdvisoryNotices(context.Context, *sbom.SBOM) ([]ports.WithheldAdvisoryNotice, error) {
	return w.notices, w.err
}

func withheldNotice(relationship ports.WithheldRelationship) ports.WithheldAdvisoryNotice {
	return ports.WithheldAdvisoryNotice{
		SourceID: "cli-osv-bulk", RecordID: "GHSA-37CH-88JC-XWX2", Reason: "multiple_cve_identities",
		Identities: []string{"CVE-2099-1001", "CVE-2099-1002"}, Ecosystem: "npm", Package: "path-to-regexp",
		Version: "0.1.7", Relationship: relationship,
	}
}

// withheldScanResult scans one npm component through the local pipeline, or through the imported-SBOM
// pipeline when imported is true.
func withheldScanResult(t *testing.T, source withheldSource, strict, imported bool) (*ScanResult, error) {
	t.Helper()
	svc := newSvcWithSources(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()},
		&fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{}, []ports.DetectionSource{source})
	doc := &sbom.SBOM{TargetRef: "myrepo", Components: []sbom.Component{
		{Name: "path-to-regexp", Version: "0.1.7", PURL: "pkg:npm/path-to-regexp@0.1.7"},
	}}
	svc.sbomGen = staticSBOM{doc: doc}
	svc.SetStrictSources(strict)
	opts := ScanOptions{Mode: ScanModeVulnerabilities}
	if imported {
		return svc.runImportedSBOMPipeline(context.Background(), "operator", "e1", time.Now(), importedsbom.Record{}, doc, opts, func(string, int, []ports.ScanDebugEvent) {}, &ports.ScanJob{})
	}
	return svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, opts)
}

func TestScanDisclosesWithheldAdvisoryRecords(t *testing.T) {
	for _, tc := range []struct {
		name         string
		source       withheldSource
		wantCoverage scanrun.CoverageStatus
		wantReason   scanrun.EngineReason
		wantWarning  string
		wantNotices  int
	}{
		{name: "record includes the version", source: withheldSource{notices: []ports.WithheldAdvisoryNotice{withheldNotice(ports.WithheldAffects)}},
			wantCoverage: scanrun.CoveragePartial, wantReason: scanrun.ReasonAdvisoryWithheld, wantNotices: 1,
			wantWarning: "the advisory catalog withheld record GHSA-37CH-88JC-XWX2 from source cli-osv-bulk (reason multiple_cve_identities; identities CVE-2099-1001, CVE-2099-1002) that names npm path-to-regexp 0.1.7: its ranges include this version, so its vulnerability is not reported"},
		{name: "record cannot be evaluated", source: withheldSource{notices: []ports.WithheldAdvisoryNotice{withheldNotice(ports.WithheldUndetermined)}},
			wantCoverage: scanrun.CoveragePartial, wantReason: scanrun.ReasonAdvisoryWithheld, wantNotices: 1,
			wantWarning: "its ranges cannot be evaluated for this version, so its vulnerability may be missing"},
		{name: "record excludes the version", source: withheldSource{notices: []ports.WithheldAdvisoryNotice{withheldNotice(ports.WithheldExcludes)}},
			wantCoverage: scanrun.CoverageComplete, wantNotices: 1, wantWarning: "its ranges exclude this version"},
		{name: "no withheld record names the package", source: withheldSource{}, wantCoverage: scanrun.CoverageComplete},
		{name: "withheld records cannot be read", source: withheldSource{err: errors.New("connection reset")},
			wantCoverage: scanrun.CoveragePartial, wantReason: scanrun.ReasonUnavailable,
			wantWarning: `detection source "advisory-store" could not read the advisory records its catalog withheld`},
	} {
		for _, imported := range []bool{false, true} {
			name := tc.name + map[bool]string{false: "/local", true: "/imported"}[imported]
			t.Run(name, func(t *testing.T) {
				result, err := withheldScanResult(t, tc.source, false, imported)
				if err != nil {
					t.Fatal(err)
				}
				outcome, ok := result.engineOutcome("sca")
				if !ok || outcome.Coverage != tc.wantCoverage || outcome.Reason != tc.wantReason {
					t.Fatalf("sca outcome %+v, want %s/%q", outcome, tc.wantCoverage, tc.wantReason)
				}
				if err := outcome.Validate(); err != nil {
					t.Fatalf("sca outcome does not validate: %v", err)
				}
				if len(result.WithheldAdvisories) != tc.wantNotices {
					t.Fatalf("withheld advisories %+v, want %d", result.WithheldAdvisories, tc.wantNotices)
				}
				warned := false
				for _, w := range result.SourceWarnings {
					if strings.Contains(w, "withheld") {
						if tc.wantWarning == "" || !strings.Contains(w, tc.wantWarning) {
							t.Fatalf("unexpected warning %q", w)
						}
						warned = true
					}
				}
				if warned != (tc.wantWarning != "") {
					t.Fatalf("warnings %q, want one containing %q", result.SourceWarnings, tc.wantWarning)
				}
			})
		}
	}
}

func TestStrictSourcesFailOnUnreadableWithheldRecords(t *testing.T) {
	for _, imported := range []bool{false, true} {
		_, err := withheldScanResult(t, withheldSource{err: errors.New("connection reset")}, true, imported)
		if err == nil || !strings.Contains(err.Error(), "read withheld advisory records (advisory-store)") {
			t.Fatalf("imported=%t: strict sources must fail closed, got %v", imported, err)
		}
	}
}

// A source gap outranks unassessed input, which outranks a withheld record, so the reason names the
// broadest gap. Each reason still leaves the engine partial.
func TestSettleVulnerabilityEnginePrecedence(t *testing.T) {
	hides := []ports.WithheldAdvisoryNotice{withheldNotice(ports.WithheldAffects)}
	excludes := []ports.WithheldAdvisoryNotice{withheldNotice(ports.WithheldExcludes)}
	for _, tc := range []struct {
		name               string
		sourceGap, partial bool
		withheld           []ports.WithheldAdvisoryNotice
		wantCoverage       scanrun.CoverageStatus
		wantReason         scanrun.EngineReason
	}{
		{"source gap first", true, true, hides, scanrun.CoveragePartial, scanrun.ReasonUnavailable},
		{"unassessed input next", false, true, hides, scanrun.CoveragePartial, scanrun.ReasonAnalysisIncomplete},
		{"withheld record", false, false, hides, scanrun.CoveragePartial, scanrun.ReasonAdvisoryWithheld},
		{"excluded version", false, false, excludes, scanrun.CoverageComplete, scanrun.ReasonNone},
		{"nothing", false, false, nil, scanrun.CoverageComplete, scanrun.ReasonNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &ScanResult{}
			r.setEnginePlan([]scanrun.EngineOutcome{{Engine: "sca", Required: true, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown}})
			r.settleVulnerabilityEngine(tc.sourceGap, tc.partial, tc.withheld)
			outcome, ok := r.engineOutcome("sca")
			if !ok || outcome.Coverage != tc.wantCoverage || outcome.Reason != tc.wantReason {
				t.Fatalf("sca outcome %+v, want %s/%q", outcome, tc.wantCoverage, tc.wantReason)
			}
		})
	}
}
