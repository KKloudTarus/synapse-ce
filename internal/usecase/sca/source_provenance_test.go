package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const detectorNotRunWarning = "did not run (tool/DB missing or errored)"

func countDetectorNotRunWarnings(warnings []string) int {
	n := 0
	for _, w := range warnings {
		if strings.Contains(w, detectorNotRunWarning) {
			n++
		}
	}
	return n
}

func TestRecordSourceProvenance(t *testing.T) {
	empty := provenancedSource{fakeSource: fakeSource{name: "grype"}}
	ready := provenancedSource{fakeSource: fakeSource{name: "grype"}, ver: "0.80.0", db: "v6@2026-12-01"}
	opaque := fakeSource{name: "osv"}
	for _, tc := range []struct {
		name       string
		sources    []ports.DetectionSource
		components int
		selected   bool
		wantWarn   int
		wantGrype  string
	}{
		{"selected matching with empty provenance warns", []ports.DetectionSource{empty}, 4, true, 1, ""},
		{"unselected matching never warns", []ports.DetectionSource{empty}, 4, false, 0, ""},
		{"empty SBOM never warns", []ports.DetectionSource{empty}, 0, true, 0, ""},
		{"source without provenance is skipped", []ports.DetectionSource{opaque}, 4, true, 0, ""},
		{"ready source records its versions", []ports.DetectionSource{ready}, 4, true, 0, "v6@2026-12-01"},
		{"ready source is recorded when matching is unselected", []ports.DetectionSource{ready}, 4, false, 0, "v6@2026-12-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tv := map[string]string{}
			grypeDB, warnings := recordSourceProvenance(tc.sources, tc.components, tc.selected, tv)
			if len(warnings) != tc.wantWarn || countDetectorNotRunWarnings(warnings) != tc.wantWarn {
				t.Fatalf("warnings = %q, want %d detector warnings", warnings, tc.wantWarn)
			}
			if grypeDB != tc.wantGrype {
				t.Fatalf("grype DB = %q, want %q", grypeDB, tc.wantGrype)
			}
			if tc.wantGrype != "" && (tv["grype"] != "0.80.0" || tv["grype-db"] != tc.wantGrype) {
				t.Fatalf("tool versions = %v", tv)
			}
		})
	}
}

// A license-only run never selects vulnerability matching. A detector that exposes empty provenance
// (an inactive double with no metadata) must leave the matching stage not run and produce no
// attempted-detector warning, on both the local and the imported-inventory result paths. The full-mode
// control selects matching against the same detector and keeps the diagnostic and the partial outcome.
func TestLicenseOnlyRunAttributesNoWarningToAnUnselectedDetector(t *testing.T) {
	licenses := staticLic{findings: []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"pkg"}}}}
	for _, imported := range []bool{false, true} {
		path := map[bool]string{false: "local", true: "imported"}[imported]
		results := map[string]*ScanResult{}
		for _, mode := range []string{ScanModeLicenses, ScanModeFull} {
			t.Run(path+"/"+mode, func(t *testing.T) {
				svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
				svc.sources = []ports.DetectionSource{unavailableProvenanceSource{}}
				svc.licScan = licenses
				doc := &sbom.SBOM{TargetRef: "myrepo", Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}
				svc.sbomGen = staticSBOM{doc: doc}
				var result *ScanResult
				var err error
				if imported {
					result, err = svc.runImportedSBOMPipeline(context.Background(), "operator", "e1", time.Now(), importedsbom.Record{}, doc, ScanOptions{Mode: mode}, func(string, int, []ports.ScanDebugEvent) {}, &ports.ScanJob{})
				} else {
					result, err = svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: mode})
				}
				if err != nil {
					t.Fatal(err)
				}
				results[mode] = result
				outcome, _ := result.engineOutcome("sca")
				got := countDetectorNotRunWarnings(result.SourceWarnings)
				switch mode {
				case ScanModeLicenses:
					if got != 0 {
						t.Fatalf("license-only run warned about an unselected detector: %q", result.SourceWarnings)
					}
					if outcome.Execution != scanrun.EngineNotRun {
						t.Fatalf("matching stage = %+v, want not_run", outcome)
					}
				case ScanModeFull:
					if got != 1 {
						t.Fatalf("selected matching lost the detector diagnostic: %q", result.SourceWarnings)
					}
					if outcome.Coverage != scanrun.CoveragePartial || result.EngineCoverage.Complete() {
						t.Fatalf("selected matching with an unavailable detector counted complete: %+v", outcome)
					}
				}
			})
		}
		lic, full := results[ScanModeLicenses], results[ScanModeFull]
		if lic == nil || full == nil {
			continue
		}
		if len(lic.Licenses) != 1 || len(lic.Licenses) != len(full.Licenses) || lic.Licenses[0].License != full.Licenses[0].License {
			t.Fatalf("%s: license results differ between modes: %+v vs %+v", path, lic.Licenses, full.Licenses)
		}
	}
}
