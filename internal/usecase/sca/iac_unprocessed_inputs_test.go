package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// renderOK renders every overlay to an empty manifest, standing in for an installed renderer.
type renderOK struct{}

func (renderOK) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{ExitCode: 0}, nil
}

// TestStoredResultNamesUnprocessedIaCInputs pins that the stored scan result names each overlay the
// renderer did not process, that a complete empty scan stores none, and that reopening the stored result
// after a renderer becomes available still returns the coverage recorded at scan time.
func TestStoredResultNamesUnprocessedIaCInputs(t *testing.T) {
	const reason = "kustomization rendering is not enabled for this scan, so overlay patches were not applied"
	cases := []struct {
		name         string
		files        map[string]string
		wantCoverage scanrun.CoverageStatus
		want         []ports.MisconfigUnprocessedInput
	}{
		{
			name:         "overlay left unrendered and no findings",
			files:        map[string]string{"deploy/kustomization.yaml": "resources: []\n"},
			wantCoverage: scanrun.CoveragePartial,
			want:         []ports.MisconfigUnprocessedInput{{Path: "deploy", Kind: ports.MisconfigInputKustomization, Reason: reason}},
		},
		{
			name:         "nothing to render and no findings",
			files:        map[string]string{"README.md": "no configuration here\n"},
			wantCoverage: scanrun.CoverageComplete,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			for name, body := range tc.files {
				path := filepath.Join(workspace, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
			engagements := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
			store := memory.NewScanResultStore()
			newService := func(scanner *misconfig.Scanner) *Service {
				svc := NewService(engagements, memory.NewFindingRepository(), nil, store, nil, nil, nil, nil,
					ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
					&fakeAcquirer{dir: workspace}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
				svc.SetMisconfigScanner(scanner)
				return svc
			}
			result, err := newService(misconfig.New()).Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			outcome, ok := result.engineOutcome("iac")
			if !ok || outcome.Coverage != tc.wantCoverage {
				t.Fatalf("iac outcome = %+v, want coverage %q", outcome, tc.wantCoverage)
			}
			for _, f := range result.Findings {
				if f.Kind == finding.KindMisconfig {
					t.Fatalf("fixture must produce no IaC finding, got %+v", f)
				}
			}
			stored, err := newService(misconfig.New()).LatestResult(ctx, "e1")
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				Inputs []ports.MisconfigUnprocessedInput `json:"iac_unprocessed_inputs"`
			}
			if err := json.Unmarshal(stored, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded.Inputs, tc.want) {
				t.Fatalf("stored unprocessed inputs = %+v, want %+v", decoded.Inputs, tc.want)
			}
			if tc.want == nil && bytes.Contains(stored, []byte(`"iac_unprocessed_inputs"`)) {
				t.Fatal("a scan with nothing unprocessed must not store the field")
			}
			// A renderer becoming available does not rewrite what the stored result recorded.
			reopened, err := newService(misconfig.New().WithKustomizeRunner(renderOK{})).LatestResult(ctx, "e1")
			if err != nil || !bytes.Equal(reopened, stored) {
				t.Fatalf("reopened result changed after the helper change: %v", err)
			}
		})
	}
}

// TestImageRootfsUnprocessedInputsCarryTheirScope pins that an overlay found in the image root filesystem
// is stored with the image scope, next to the workspace overlay, so the two passes stay distinguishable.
func TestImageRootfsUnprocessedInputsCarryTheirScope(t *testing.T) {
	const reason = "kustomization rendering is not enabled for this scan, so overlay patches were not applied"
	workspace, rootfs := t.TempDir(), t.TempDir()
	for _, dir := range []string{filepath.Join(workspace, "app"), filepath.Join(rootfs, "etc", "deploy")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("resources: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, memory.NewFindingRepository(), nil, memory.NewScanResultStore(), nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: workspace, rootfs: rootfs}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetMisconfigScanner(misconfig.New())
	result, err := svc.Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	want := []ports.MisconfigUnprocessedInput{
		{Path: "app", Kind: ports.MisconfigInputKustomization, Reason: reason},
		{Path: "etc/deploy", Kind: ports.MisconfigInputKustomization, Reason: reason, Scope: ports.MisconfigScopeImageFilesystem},
	}
	if !reflect.DeepEqual(result.IaCUnprocessedInputs, want) {
		t.Fatalf("unprocessed inputs = %+v, want %+v", result.IaCUnprocessedInputs, want)
	}
}

// TestNoteIaCUnprocessedKeepsTheCombinedCap pins that two passes together never store more than the cap.
func TestNoteIaCUnprocessedKeepsTheCombinedCap(t *testing.T) {
	pass := make([]ports.MisconfigUnprocessedInput, ports.MaxMisconfigUnprocessedInputs-1)
	var result ScanResult
	result.noteIaCUnprocessed("", pass)
	result.noteIaCUnprocessed(ports.MisconfigScopeImageFilesystem, pass)
	if got := len(result.IaCUnprocessedInputs); got != ports.MaxMisconfigUnprocessedInputs {
		t.Fatalf("stored %d inputs, want the cap %d", got, ports.MaxMisconfigUnprocessedInputs)
	}
	if last := result.IaCUnprocessedInputs[len(result.IaCUnprocessedInputs)-1]; last.Scope != ports.MisconfigScopeImageFilesystem {
		t.Fatalf("the second pass entry lost its scope: %+v", last)
	}
}

// TestIaCOutcomeCountsBothUnrenderedChartsAndOverlays pins that a scan leaving both a chart and an overlay
// unrendered reports both counts, so the engine outcome agrees with the inputs the result names.
func TestIaCOutcomeCountsBothUnrenderedChartsAndOverlays(t *testing.T) {
	workspace := t.TempDir()
	for name, body := range map[string]string{
		"helm/web/Chart.yaml":     "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"apps/kustomization.yaml": "resources: []\n",
	} {
		path := filepath.Join(workspace, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: workspace}, &fakeAudit{}, &fakeDetector{})
	svc.SetMisconfigScanner(misconfig.New())
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	outcome, ok := result.engineOutcome("iac")
	if !ok || outcome.Coverage != scanrun.CoveragePartial {
		t.Fatalf("iac outcome = %+v, want partial", outcome)
	}
	if outcome.Counts[scanrun.MeasureUnrenderedCharts] != 1 || outcome.Counts[scanrun.MeasureFilesUnscanned] != 1 {
		t.Fatalf("iac counts = %v, want 1 unrendered chart and 1 unscanned overlay", outcome.Counts)
	}
	if len(result.IaCUnprocessedInputs) != 2 {
		t.Fatalf("named inputs = %+v, want the chart and the overlay", result.IaCUnprocessedInputs)
	}
}

// TestStoredResultCarriesItsScanID pins that the cached result names the sealed evidence link of the run
// that produced it, so a reader can tell a newer job's result from an older run's cache that a failed
// best-effort write left behind. The sealed content itself does not carry the ID.
func TestStoredResultCarriesItsScanID(t *testing.T) {
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "deploy", "kustomization.yaml"), []byte("resources: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	clock := fakeClock{t: time.Unix(0, 0).UTC()}
	audit := &fakeAudit{}
	links := &fakeEvidence{}
	vault, err := evidenceuc.NewService(links, nil, audit, clock, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewScanResultStore()
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, memory.NewFindingRepository(), nil, store, nil, nil, vault, nil,
		ports.Provenance{}, clock, audit, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: workspace}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetMisconfigScanner(misconfig.New())
	result, err := svc.Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(links.items) != 1 {
		t.Fatalf("want one sealed scan link, got %d", len(links.items))
	}
	sealed := links.items[0]
	if result.ScanID == "" || result.ScanID != sealed.ID.String() {
		t.Fatalf("result scan_id = %q, want the sealed link %q", result.ScanID, sealed.ID)
	}
	if bytes.Contains(sealed.Content, []byte(`"scan_id"`)) {
		t.Fatal("the sealed content must not carry the scan_id set after sealing")
	}
	stored, err := svc.LatestResult(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(stored, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ScanID != result.ScanID {
		t.Fatalf("stored scan_id = %q, want %q", decoded.ScanID, result.ScanID)
	}
}
