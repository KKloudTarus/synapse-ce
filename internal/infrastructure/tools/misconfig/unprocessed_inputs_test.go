package misconfig

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// renderingRunner answers every render with a fixed manifest, so a chart or overlay counts as processed.
type renderingRunner struct{ rendered []byte }

func (r renderingRunner) Run(_ context.Context, _ ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{Stdout: r.rendered, ExitCode: 0}, nil
}

const (
	disabledOverlayReason = "kustomization rendering is not enabled for this scan, so overlay patches were not applied"
	disabledHelmReason    = "helm rendering is not enabled for this scan, so the chart's values were not applied"
)

// TestScanConfigsReportNamesUnprocessedInputs pins that each Helm chart and Kustomize overlay a renderer
// did not process is named by directory, kind and reason, and that a processed or empty tree names none.
func TestScanConfigsReportNamesUnprocessedInputs(t *testing.T) {
	overlayTree := map[string]string{
		"deploy/base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
		"deploy/base/deployment.yaml":            privilegedDeployment,
		"deploy/overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
		"deploy/overlays/prd/kustomization.yaml": "resources:\n  - ../../base\n",
	}
	chartTree := map[string]string{
		"helm/web/Chart.yaml":            "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"helm/web/templates/deploy.yaml": "kind: Deployment\n",
		"helm/lib/Chart.yaml":            "apiVersion: v2\nname: lib\nversion: 0.1.0\ntype: library\n",
	}
	cases := []struct {
		name           string
		files          map[string]string
		scanner        func() *Scanner
		want           []ports.MisconfigUnprocessedInput
		wantUnassessed int
		wantCharts     int
	}{
		{
			name:    "overlays with rendering disabled",
			files:   overlayTree,
			scanner: New,
			want: []ports.MisconfigUnprocessedInput{
				{Path: "deploy/base", Kind: ports.MisconfigInputKustomization, Reason: disabledOverlayReason},
				{Path: "deploy/overlays/dev", Kind: ports.MisconfigInputKustomization, Reason: disabledOverlayReason},
				{Path: "deploy/overlays/prd", Kind: ports.MisconfigInputKustomization, Reason: disabledOverlayReason},
			},
			wantUnassessed: 3,
		},
		{
			name:  "overlay roots whose render failed",
			files: overlayTree,
			scanner: func() *Scanner {
				return New().WithKustomizeRunner(failingRunner{})
			},
			want: []ports.MisconfigUnprocessedInput{
				{Path: "deploy/overlays/dev", Kind: ports.MisconfigInputKustomization},
				{Path: "deploy/overlays/prd", Kind: ports.MisconfigInputKustomization},
			},
			wantUnassessed: 2,
		},
		{
			name:  "overlays that rendered",
			files: overlayTree,
			scanner: func() *Scanner {
				return New().WithKustomizeRunner(mockKustomizeRunner{rendered: []byte(privilegedDeployment)})
			},
		},
		{
			name:    "chart with rendering disabled, library chart skipped",
			files:   chartTree,
			scanner: New,
			want: []ports.MisconfigUnprocessedInput{
				{Path: "helm/web", Kind: ports.MisconfigInputHelmChart, Reason: disabledHelmReason},
			},
			wantCharts: 1,
		},
		{
			name:  "chart that rendered",
			files: chartTree,
			scanner: func() *Scanner {
				return New().WithHelmRunner(renderingRunner{rendered: []byte(privilegedDeployment)})
			},
		},
		{
			name:    "kustomization at the scan root",
			files:   map[string]string{"kustomization.yaml": "resources: []\n"},
			scanner: New,
			want: []ports.MisconfigUnprocessedInput{
				{Path: ".", Kind: ports.MisconfigInputKustomization, Reason: disabledOverlayReason},
			},
			wantUnassessed: 1,
		},
		{
			name:  "kustomization at the scan root whose render failed",
			files: map[string]string{"kustomization.yaml": "resources: []\n"},
			scanner: func() *Scanner {
				return New().WithKustomizeRunner(failingRunner{})
			},
			want:           []ports.MisconfigUnprocessedInput{{Path: ".", Kind: ports.MisconfigInputKustomization}},
			wantUnassessed: 1,
		},
		{
			name: "charts and overlays ordered by path",
			files: map[string]string{
				"helm/web/Chart.yaml":     "apiVersion: v2\nname: web\nversion: 0.1.0\n",
				"apps/kustomization.yaml": "resources: []\n",
			},
			scanner: New,
			want: []ports.MisconfigUnprocessedInput{
				{Path: "apps", Kind: ports.MisconfigInputKustomization, Reason: disabledOverlayReason},
				{Path: "helm/web", Kind: ports.MisconfigInputHelmChart, Reason: disabledHelmReason},
			},
			wantUnassessed: 1,
			wantCharts:     1,
		},
		{
			name:    "empty tree",
			files:   map[string]string{"README.md": "nothing to render\n"},
			scanner: New,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files)
			var first []ports.MisconfigUnprocessedInput
			for run := range 2 {
				rep, err := tc.scanner().ScanConfigsReport(context.Background(), root)
				if err != nil {
					t.Fatalf("ScanConfigsReport: %v", err)
				}
				got := rep.UnprocessedInputs
				if run == 0 {
					first = got
				} else if !reflect.DeepEqual(first, got) {
					t.Fatalf("two scans of one tree disagree:\n%+v\n%+v", first, got)
				}
				if rep.UnassessedInputs != tc.wantUnassessed || rep.UnrenderedCharts != tc.wantCharts {
					t.Fatalf("unassessed=%d charts=%d, want %d and %d", rep.UnassessedInputs, rep.UnrenderedCharts, tc.wantUnassessed, tc.wantCharts)
				}
				if len(got) != len(tc.want) {
					t.Fatalf("unprocessed inputs = %+v, want %+v", got, tc.want)
				}
				for i, w := range tc.want {
					g := got[i]
					if g.Path != w.Path || g.Kind != w.Kind {
						t.Fatalf("input %d = %+v, want path %q kind %q", i, g, w.Path, w.Kind)
					}
					if w.Reason != "" && g.Reason != w.Reason {
						t.Fatalf("input %d reason = %q, want %q", i, g.Reason, w.Reason)
					}
					if g.Reason == "" {
						t.Fatalf("input %d has no reason", i)
					}
					if g.Kind == ports.MisconfigInputKustomization && !slices.Contains(rep.UnassessedReasons, g.Reason) {
						t.Fatalf("input %d reason %q is missing from the report reasons %q", i, g.Reason, rep.UnassessedReasons)
					}
				}
			}
		})
	}
}

// TestScanConfigsReportCapsUnprocessedInputs pins the list cap: names stop at the limit while the
// unassessed counter keeps the exact total.
func TestScanConfigsReportCapsUnprocessedInputs(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{}
	total := ports.MaxMisconfigUnprocessedInputs + 5
	for i := range total {
		files[fmt.Sprintf("apps/a%03d/kustomization.yaml", i)] = "resources: []\n"
	}
	writeTree(t, root, files)
	rep, err := New().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigsReport: %v", err)
	}
	if rep.UnassessedInputs != total {
		t.Fatalf("unassessed = %d, want %d", rep.UnassessedInputs, total)
	}
	if len(rep.UnprocessedInputs) != ports.MaxMisconfigUnprocessedInputs {
		t.Fatalf("named %d inputs, want the cap %d", len(rep.UnprocessedInputs), ports.MaxMisconfigUnprocessedInputs)
	}
	if rep.UnprocessedInputs[0].Path != "apps/a000" {
		t.Fatalf("first named input = %q, want apps/a000", rep.UnprocessedInputs[0].Path)
	}
}
