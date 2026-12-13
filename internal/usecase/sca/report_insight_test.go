package sca

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	reportinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

func TestStoredReportActivity(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	eng := &engagement.Engagement{ID: "e1", Name: "Stored review", Status: engagement.StatusDraft}
	eng.Audit.UpdatedAt = time.Unix(100, 0).UTC()
	manual := finding.Finding{ID: "entry-42", EngagementID: eng.ID, Kind: finding.KindManual, Title: "Review note", Severity: shared.SeverityLow, Status: finding.StatusConfirmed}
	retained := finding.Finding{ID: "entry-73", EngagementID: eng.ID, Kind: finding.KindSCA, Title: "Retained record", Severity: shared.SeverityLow, Status: finding.StatusConfirmed, Sources: []string{"osv", "osv", "private-source"}}
	complete := scanrun.EngineOutcome{Engine: "sca", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete}
	partial := scanrun.EngineOutcome{Engine: "sca", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonUnavailable}
	event := func(source string, status ports.ScanDebugStatus) ports.ScanDebugEvent {
		return ports.ScanDebugEvent{Stage: stageVulns, Step: source, Tool: source, Status: status, Message: "private-message", Counts: map[string]int{"components": 1}}
	}
	owned := event("advisory-store", ports.ScanDebugSucceeded)
	interrupted := scanrun.EngineOutcome{Engine: "sca", Required: true, Execution: scanrun.EngineTimedOut, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonDeadlineExceeded}
	licenses := scanrun.EngineOutcome{Engine: "licenses", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete}
	skipped := scanrun.EngineOutcome{Engine: "sca", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotSelected}
	manifest := ports.ScanManifest{ToolVersions: map[string]string{"advisory-store-db": "1 advisories@2026-01-01"}, PinnedInputs: []string{"correlation", "kev-catalog", "epss"}, UnpinnedInputs: []string{"osv.dev", "grype-db", "private-input"}}
	for _, tc := range []struct {
		name        string
		result      *ScanResult
		findings    []finding.Finding
		want, avoid []string
	}{
		{
			name:  "empty draft",
			want:  []string{"Manual findings in this report: 0", "No scan result is recorded."},
			avoid: []string{"entry-42", "threshold", "LOW RISK"},
		},
		{
			name: "manual draft", findings: []finding.Finding{manual},
			want:  []string{"Manual findings in this report: 1", "No scan result is recorded.", "entry-42", "Review note"},
			avoid: []string{"Third-party findings: 1", "LOW RISK", "EPSS", "CISA KEV"},
		},
		{
			name:   "owned only",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}, Manifest: manifest, DebugEvents: []ports.ScanDebugEvent{owned}},
			want:   []string{"Scan coverage is complete", "Synapse advisory store", "Reproducibility score: 100%", "Pinned: correlation, kev-catalog, epss"},
			avoid:  []string{"OSV", "osv.dev", "Grype", "grype-db"},
		},
		{
			name:   "partial",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{partial}, Manifest: manifest, DebugEvents: []ports.ScanDebugEvent{owned, event("osv", ports.ScanDebugFailed), event("grype", ports.ScanDebugSucceeded)}},
			want:   []string{"Scan coverage is partial", "Synapse advisory store", "INCONCLUSIVE"},
			avoid:  []string{"OSV", "osv.dev", "Grype", "grype-db", "LOW RISK"},
		},
		{
			name:   "interrupted after one source",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{interrupted}, Manifest: manifest, DebugEvents: []ports.ScanDebugEvent{owned, event("osv", ports.ScanDebugRunning)}},
			want:   []string{"Scan coverage is partial", "Synapse advisory store", "INCONCLUSIVE"},
			avoid:  []string{"OSV", "osv.dev", "Grype", "grype-db", "LOW RISK"},
		},
		{
			name:   "complete empty",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}},
			want:   []string{"Scan coverage is complete", "Detection sources are unknown", "Manual findings in this report: 0"},
			avoid:  []string{"No scan result", "OSV", "Grype", "INCONCLUSIVE"},
		},
		{
			name: "unused comparison",
			result: &ScanResult{
				EngineOutcomes: []scanrun.EngineOutcome{complete},
				SBOM:           &sbom.SBOM{Components: []sbom.Component{{PURL: "pkg:deb/debian/example@1"}, {Name: "local"}}},
				DebugEvents:    []ports.ScanDebugEvent{event("osv", ports.ScanDebugSucceeded)},
				VulnDBSnapshot: "osv.dev@2026-01-01T00:00:00Z",
			},
			want:  []string{"Detection sources are unknown"},
			avoid: []string{"OSV", "osv.dev", "Reproducibility score"},
		},
		{
			name: "multiple sources", findings: []finding.Finding{manual},
			result: &ScanResult{
				SBOM:           &sbom.SBOM{Components: []sbom.Component{{PURL: "pkg:npm/example@1.0.0"}}},
				EngineOutcomes: []scanrun.EngineOutcome{complete},
				Manifest:       ports.ScanManifest{GrypeDBVersion: "schema-v5@2026-01-01T00:00:00Z"}, VulnDBSnapshot: "osv.dev@2026-01-01T00:00:00Z",
				DebugEvents: []ports.ScanDebugEvent{event("osv", ports.ScanDebugSucceeded), event("grype", ports.ScanDebugSucceeded)},
			},
			want:  []string{"Manual findings in this report: 1", "Recorded detection sources: OSV, Grype", "entry-42", "osv.dev@2026-01-01", "schema-v5@2026-01-01", "Reproducibility score: 50%", "Pinned: grype-db", "Unpinned: osv.dev"},
			avoid: []string{"Synapse advisory store"},
		},
		{
			name:   "malformed build label",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}, Manifest: ports.ScanManifest{GrypeDBVersion: "schema-@+"}, DebugEvents: []ports.ScanDebugEvent{event("grype", ports.ScanDebugSucceeded)}},
			want:   []string{"Detection sources are unknown"},
			avoid:  []string{"schema-@", "Grype", "grype-db"},
		},
		{
			name:   "unknown source",
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}, DebugEvents: []ports.ScanDebugEvent{event("private-source", ports.ScanDebugSucceeded)}},
			want:   []string{"Detection sources are unknown"},
			avoid:  []string{"OSV", "Grype", "Synapse advisory store"},
		},
		{
			name: "retained sources", findings: []finding.Finding{retained},
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{licenses, skipped}, IncludesPreviousResults: true, Manifest: manifest, DebugEvents: []ports.ScanDebugEvent{owned}},
			want:   []string{"entry-73", "Sources on included findings: OSV (1)", "Manual findings in this report: 0", "INCONCLUSIVE", "Software composition analysis did not run"},
			avoid:  []string{"Recorded detection sources: OSV", "Synapse advisory store", "Grype", "OSV (2)", "kev-catalog", "correlation", "epss", "Reproducibility score"},
		},
		{
			name: "closed records",
			findings: []finding.Finding{
				{ID: "entry-91", DedupKey: "record-b", EngagementID: eng.ID, Kind: finding.KindManual, Title: "Closed record", Severity: shared.SeverityCritical, Status: finding.StatusRemediated},
				{ID: "entry-92", DedupKey: "record-a", EngagementID: eng.ID, Kind: finding.KindManual, Title: "Closed record", Severity: shared.SeverityCritical, Status: finding.StatusFalsePos},
			},
			result: &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}},
			want:   []string{"entry-91", "entry-92", "Manual findings in this report: 2"},
			avoid:  []string{"HIGH RISK", "Top Findings", "Top remediation priorities", "require prompt remediation", "EPSS"},
		},
		{
			name:     "historical only",
			findings: []finding.Finding{{ID: "entry-90", EngagementID: eng.ID, Kind: finding.KindSCA, Class: finding.ClassFirstPartyHistoric, Title: "Past advisory", Severity: shared.SeverityCritical, Status: finding.StatusConfirmed, KEV: true}},
			result:   &ScanResult{EngineOutcomes: []scanrun.EngineOutcome{complete}},
			want:     []string{"entry-90", "Past advisory", "informational", "no current findings"},
			avoid:    []string{"HIGH RISK", "Top Findings", "Top remediation priorities", "should be prioritized", "LOW RISK"},
		},
		{
			name:   "legacy",
			result: &ScanResult{EngineCoverage: scanrun.EngineCoverage{Status: scanrun.CoverageComplete, Required: 1, Completed: 1}, Manifest: manifest},
			want:   []string{"Scan coverage is unknown", "INCONCLUSIVE"},
			avoid:  []string{"Scan coverage is complete", "OSV", "Grype", "Synapse advisory store"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{}
			if tc.result != nil {
				raw, err := json.Marshal(tc.result)
				if err != nil {
					t.Fatal(err)
				}
				svc.results = staticScanResultStore{data: raw}
			}
			findings := memory.NewFindingRepository()
			if err := findings.Upsert(ctx, tc.findings); err != nil {
				t.Fatal(err)
			}
			docs := reportuc.NewService(&fakeEngRepo{eng: eng}, findings, nil, nil, reportinfra.NewRenderer(), svc, fakeClock{}, "test")
			docs.RegisterFormat(reportuc.FormatHTML, reportinfra.NewHTMLRenderer())
			docs.RegisterFormat(reportuc.FormatDOCX, reportinfra.NewDOCXRenderer())
			for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX, "pdf"} {
				t.Run(format, func(t *testing.T) {
					render := func() []byte {
						var data []byte
						var err error
						if format == "pdf" {
							data, _, err = docs.Generate(ctx, shared.DefaultTenant, eng.ID)
						} else {
							data, _, _, err = docs.Render(ctx, shared.DefaultTenant, eng.ID, reportuc.Options{Format: format})
						}
						if err != nil {
							t.Fatal(err)
						}
						return data
					}
					data := render()
					if !bytes.Equal(data, render()) {
						t.Fatal("same stored report changed on repeat render")
					}
					text := storedReportText(t, format, data)
					if tc.name == "closed records" && strings.Index(text, "entry-92") >= strings.Index(text, "entry-91") {
						t.Error("equal-ranked records do not follow the stored tie order")
					}
					if !strings.Contains(strings.ToLower(text), "draft") {
						t.Error("missing draft status")
					}
					for _, phrase := range tc.want {
						if !strings.Contains(text, phrase) {
							t.Errorf("missing %q", phrase)
						}
					}
					for _, phrase := range append(tc.avoid, "private-", "recorded manually", "authorized security assessment conducted", "Testing was authorized", "Dependency versions resolved with confidence.") {
						if strings.Contains(text, phrase) {
							t.Errorf("unsupported %q", phrase)
						}
					}
				})
			}
		})
	}
}

func storedReportText(t *testing.T, format string, data []byte) string {
	t.Helper()
	switch format {
	case reportuc.FormatDOCX:
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		data, err = fs.ReadFile(archive, "word/document.xml")
		if err != nil {
			t.Fatal(err)
		}
	case "pdf":
		bin, err := exec.LookPath("pdftotext")
		if err != nil {
			t.Skip("PDF text extraction requires pdftotext")
		}
		file := filepath.Join(t.TempDir(), "report.pdf")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		data, err = exec.CommandContext(t.Context(), bin, "-enc", "UTF-8", file, "-").Output()
		if err != nil {
			t.Fatal(err)
		}
	}
	return strings.Join(strings.Fields(string(data)), " ")
}
