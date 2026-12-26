package sca

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var licenseFreshnessNow = time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)

func licenseFreshnessService(t *testing.T, db string) (*Service, *sbom.SBOM) {
	t.Helper()
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: licenseFreshnessNow}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
	svc.sources = []ports.DetectionSource{provenancedSource{fakeSource: fakeSource{name: "grype"}, ver: "0.80.0", db: db}}
	svc.licScan = staticLic{findings: []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"pkg"}}}}
	doc := &sbom.SBOM{TargetRef: "myrepo", Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT"}}}}}
	svc.sbomGen = staticSBOM{doc: doc}
	svc.SetDBMaxAgeDays(7)
	return svc, doc
}

func anyWarningContains(warnings []string, parts ...string) bool {
	for _, w := range warnings {
		matches := true
		for _, part := range parts {
			if !strings.Contains(w, part) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// A license-only run selects no vulnerability matching, so a stale or unreadable vulnerability-DB
// marker reported by a source must not produce a freshness warning on either the local or the
// imported-inventory path. The same marker in full mode keeps its established warning.
func TestLicenseOnlyRunEmitsNoVulnerabilityDBFreshnessWarning(t *testing.T) {
	cases := []struct {
		name       string
		db         string
		wantWarn   []string
		licenseRun string
	}{
		{"stale DB", "schema-5@2020-01-01T00:00:00Z", []string{"grype-db vulnerability DB is", "days old"}, "stale"},
		{"unparseable DB date", "schema-5@not-a-date", []string{"grype-db vulnerability DB", "freshness cannot be verified"}, "unparseable"},
	}
	for _, tc := range cases {
		for _, imported := range []bool{false, true} {
			path := map[bool]string{false: "local", true: "imported"}[imported]
			t.Run(tc.licenseRun+"/"+path, func(t *testing.T) {
				results := map[string]*ScanResult{}
				for _, mode := range []string{ScanModeLicenses, ScanModeFull} {
					svc, doc := licenseFreshnessService(t, tc.db)
					var result *ScanResult
					var err error
					if imported {
						result, err = svc.runImportedSBOMPipeline(context.Background(), "operator", "e1", licenseFreshnessNow, importedsbom.Record{}, doc, ScanOptions{Mode: mode}, func(string, int, []ports.ScanDebugEvent) {}, &ports.ScanJob{})
					} else {
						result, err = svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: mode})
					}
					if err != nil {
						t.Fatal(err)
					}
					results[mode] = result
					fresh := anyWarningContains(result.SourceWarnings, tc.wantWarn...)
					outcome, _ := result.engineOutcome("sca")
					switch mode {
					case ScanModeLicenses:
						if fresh {
							t.Fatalf("license-only run emitted a vulnerability-DB freshness warning: %q", result.SourceWarnings)
						}
						if len(result.SourceWarnings) != 0 {
							t.Fatalf("license-only run emitted source warnings: %q", result.SourceWarnings)
						}
						if outcome.Execution != scanrun.EngineNotRun || outcome.Reason != scanrun.ReasonNotSelected {
							t.Fatalf("matching stage = %+v, want not_run/not_selected", outcome)
						}
					case ScanModeFull:
						if !fresh {
							t.Fatalf("full run lost its vulnerability-DB freshness warning: %q", result.SourceWarnings)
						}
					}
				}
				lic, full := results[ScanModeLicenses], results[ScanModeFull]
				if len(lic.Licenses) != 1 || !reflect.DeepEqual(lic.Licenses, full.Licenses) {
					t.Fatalf("%s: license results differ between modes: %+v vs %+v", path, lic.Licenses, full.Licenses)
				}
				if lic.LicenseCoverage.Total == 0 || lic.LicenseCoverage != full.LicenseCoverage || !reflect.DeepEqual(lic.ComponentLicenses, full.ComponentLicenses) {
					t.Fatalf("%s: license coverage differs between modes: %+v vs %+v", path, lic.LicenseCoverage, full.LicenseCoverage)
				}
			})
		}
	}
}

// When the SBOM producer fails, matching does not run even though the OS cataloger still adds
// packages. The run keeps the producer failure and omits a stale vulnerability-DB warning for the
// matching stage that never ran.
func TestFailedSBOMProducerEmitsNoVulnerabilityDBFreshnessWarning(t *testing.T) {
	rootfs := t.TempDir()
	svc, _ := licenseFreshnessService(t, "schema-5@2020-01-01T00:00:00Z")
	svc.acquirer = &fakeAcquirer{dir: t.TempDir(), rootfs: rootfs, image: &sbom.ImageInfo{}}
	svc.sbomGen = erroringSBOM{}
	svc.SetOSPackageCataloger(staticOSPackageCataloger{components: []sbom.Component{{Name: "openssl", Version: "3.0.2-0ubuntu1", PURL: "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=ubuntu-22.04"}}})
	result, err := svc.ScanWithOptions(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.SBOM.Components) == 0 {
		t.Fatal("OS cataloger added no component; the case does not exercise a nonempty SBOM")
	}
	if !anyWarningContains(result.SourceWarnings, "SBOM generation did not run") {
		t.Fatalf("producer failure warning missing: %q", result.SourceWarnings)
	}
	if anyWarningContains(result.SourceWarnings, "vulnerability DB") || anyWarningContains(result.SourceWarnings, "freshness cannot be verified") {
		t.Fatalf("unattempted matching emitted a vulnerability-DB freshness warning: %q", result.SourceWarnings)
	}
	sca, _ := result.engineOutcome("sca")
	if sca.Execution != scanrun.EngineNotRun || sca.Reason != scanrun.ReasonUpstreamFailure {
		t.Fatalf("matching stage = %+v, want not_run/upstream_failure", sca)
	}
}
