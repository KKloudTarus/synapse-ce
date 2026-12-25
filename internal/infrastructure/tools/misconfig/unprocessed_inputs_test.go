package misconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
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

// stderrRunner fails every render with the given stderr, as helm does when it refuses a chart.
type stderrRunner struct{ stderr string }

func (r stderrRunner) Run(_ context.Context, _ ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{ExitCode: 1, Stderr: []byte(r.stderr)}, nil
}

// A refusal helm does not phrase in one of the recognised ways maps to a fixed sentence: its own text can
// name the checkout directory. The recognised refusals keep their actionable sentences.
func TestHelmFailureReasonIsPathFree(t *testing.T) {
	for _, tc := range []struct {
		stderr, want string
	}{
		{"Error: open /tmp/checkouts/demo/Chart.yaml: permission denied", helmUnknownFailure},
		{"walk.go:74: found symbolic link\nError: lstat /home/runner/work/app/charts/web: no such file or directory", helmUnknownFailure},
		{"Error: INSTALLATION FAILED: something new", helmUnknownFailure},
		{"", helmUnknownFailure},
		{"no error line at all", helmUnknownFailure},
		{"Error: found in Chart.yaml, but missing in charts/ directory: redis", "a declared chart dependency is not vendored (run `helm dependency build`)"},
		{"Error: validation: chart.metadata.name is required", "Chart.yaml declares no name"},
		{"Error: execution error at (web/templates/deploy.yaml:3:4): set values.image", "the chart needs values the scan cannot supply"},
	} {
		got := helmFailureReason([]byte(tc.stderr))
		if got != tc.want {
			t.Errorf("helmFailureReason(%q) = %q, want %q", tc.stderr, got, tc.want)
		}
		if strings.Contains(got, "/") {
			t.Errorf("helmFailureReason(%q) = %q carries a path", tc.stderr, got)
		}
	}
}

// A chart at the scan root is recorded as ".", also when the root is given with a trailing separator, and
// its serialized reason carries no host path: neither the checkout path helm printed nor the scan root.
func TestRootChartUnprocessedInputIsDotAndPathFree(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"templates/deploy.yaml": "kind: Deployment\n",
	})
	for _, stderr := range []string{
		"Error: open /tmp/checkouts/demo/Chart.yaml: permission denied",
		"Error: open " + root + string(os.PathSeparator) + "Chart.yaml: permission denied",
	} {
		for _, scanRoot := range []string{root, root + string(os.PathSeparator)} {
			report, err := New().WithHelmRunner(stderrRunner{stderr: stderr}).ScanConfigsReport(context.Background(), scanRoot)
			if err != nil {
				t.Fatalf("ScanConfigsReport(%q): %v", scanRoot, err)
			}
			want := []ports.MisconfigUnprocessedInput{{Path: ".", Kind: ports.MisconfigInputHelmChart, Reason: helmUnknownFailure}}
			if !reflect.DeepEqual(report.UnprocessedInputs, want) {
				t.Errorf("root %q: unprocessed = %+v, want %+v", scanRoot, report.UnprocessedInputs, want)
			}
			data, err := json.Marshal(report.UnprocessedInputs)
			if err != nil {
				t.Fatal(err)
			}
			for _, leak := range []string{"/tmp/checkouts", root, filepath.ToSlash(root)} {
				if strings.Contains(string(data), leak) {
					t.Errorf("root %q: serialized inputs %s carry the host path %q", scanRoot, data, leak)
				}
			}
		}
	}
}

// resultRunner answers every render with one fixed result and error.
type resultRunner struct {
	res ports.ToolResult
	err error
}

func (r resultRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	return r.res, r.err
}

// A renderer the host could not start has its own fixed reason, so a reader is not told that a valid chart or
// overlay is broken. A timeout, a cancellation and a refusal of the renderer itself keep the render reasons.
func TestRendererStartFailureHasItsOwnReason(t *testing.T) {
	const kustomizeFailed = "kustomize build failed, so this overlay's patches were not applied"
	exit := func(code int, stderr string) resultRunner {
		return resultRunner{res: ports.ToolResult{ExitCode: code, Stderr: []byte(stderr)}}
	}
	for _, tc := range []struct {
		name       string
		runner     resultRunner
		notStarted bool
	}{
		{"digest mismatch", resultRunner{err: errors.New(`validation error: binary integrity check failed: "/opt/tools/helm" hash mismatch`)}, true},
		{"limits refused", resultRunner{err: errors.New("sandbox unavailable: cgroup limits are required: mkdir /sys/fs/cgroup/x: permission denied")}, true},
		{"binary absent in the sandbox", exit(1, "bwrap: execvp /opt/tools/helm: No such file or directory\n"), true},
		{"systemd scope refused", exit(1, "Failed to connect to user scope bus via local transport: No such file or directory\n"), true},
		{"binary for another architecture", exit(2, "/opt/tools/helm: 1: Syntax error: word unexpected (expecting \")\")\n"), true},
		{"chart that quotes a binary header", exit(1, "Error: execution error at (web/templates/a.yaml:1:4): \x7fELF\n"), false},
		{"chart that quotes a shell", exit(1, "Error: execution error at (web/templates/a.yaml:1:4): Syntax error: word unexpected\n"), false},
		{"panic that quotes a shell", exit(2, "panic: cannot unmarshal \"Syntax error: x\"\n\ngoroutine 1 [running]:\n"), false},
		{"wrapper without its target", exit(127, "/opt/tools/helm: 2: exec: /no/helm: not found\n"), true},
		{"wrapper target not executable", exit(126, ""), true},
		{"renderer crashed", exit(2, "panic: runtime error\n"), false},
		{"timeout", resultRunner{res: ports.ToolResult{TimedOut: true}, err: errors.New(`toolrunner: "/usr/bin/bwrap" exceeded its 45s timeout`)}, false},
		{"cancelled", resultRunner{err: fmt.Errorf("toolrunner: run: %w", context.Canceled)}, false},
		{"deadline", resultRunner{err: fmt.Errorf("toolrunner: run: %w", context.DeadlineExceeded)}, false},
		{"renderer refused the input", exit(1, "Error: parse error at (web/templates/bwrap: x.yaml:1)\n"), false},
		{"renderer killed", exit(137, ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"chart/Chart.yaml":           "apiVersion: v2\nname: web\nversion: 0.1.0\n",
				"overlay/kustomization.yaml": "resources: []\n",
			})
			s := New().WithHelmRunner(tc.runner).WithKustomizeRunner(tc.runner)
			s.helmBin, s.kustomizeBin = os.Args[0], os.Args[0] // present on the host; the runner decides the result
			rep, err := s.ScanConfigsReport(context.Background(), root)
			if err != nil {
				t.Fatalf("ScanConfigsReport: %v", err)
			}
			helmReason, kustomizeReason := helmUnknownFailure, kustomizeFailed
			if tc.notStarted {
				helmReason, kustomizeReason = helmNotStarted, kustomizeNotStarted
			}
			want := []ports.MisconfigUnprocessedInput{
				{Path: "chart", Kind: ports.MisconfigInputHelmChart, Reason: helmReason},
				{Path: "overlay", Kind: ports.MisconfigInputKustomization, Reason: kustomizeReason},
			}
			if !reflect.DeepEqual(rep.UnprocessedInputs, want) {
				t.Fatalf("unprocessed = %+v, want %+v", rep.UnprocessedInputs, want)
			}
		})
	}
}

// A direct run whose binary exists but cannot be executed is a start failure too, while one that runs and
// refuses its input is a failed render.
func TestDirectRendererStartFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses executable file modes")
	}
	root, bin := t.TempDir(), t.TempDir()
	writeTree(t, root, map[string]string{
		"chart/Chart.yaml":           "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"overlay/kustomization.yaml": "resources: []\n",
	})
	for script, want := range map[string][]string{
		"#!/nonexistent/interpreter\n":              {helmNotStarted, kustomizeNotStarted},
		"#!/bin/sh\nexec /nonexistent/renderer\n":   {helmNotStarted, kustomizeNotStarted},
		"#!/bin/sh\necho 'Error: no' >&2\nexit 1\n": {helmUnknownFailure, "kustomize build failed, so this overlay's patches were not applied"},
	} {
		tool := filepath.Join(bin, "tool")
		if err := os.WriteFile(tool, []byte(script), 0o755); err != nil { // #nosec G306 -- the test executes it.
			t.Fatal(err)
		}
		s := New().WithHelmDirect().WithKustomizeDirect()
		s.helmBin, s.kustomizeBin = tool, tool
		rep, err := s.ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatalf("ScanConfigsReport: %v", err)
		}
		var got []string
		for _, in := range rep.UnprocessedInputs {
			got = append(got, in.Reason)
		}
		if !slices.Equal(got, want) {
			t.Errorf("script %q: reasons = %q, want %q", script, got, want)
		}
	}
}

// A missing binary has the same reason in a sandboxed scan and in a direct one, so the API and the CLI agree.
func TestMissingRendererReasonIsTheSameInBothModes(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"chart/Chart.yaml":           "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"overlay/kustomization.yaml": "resources: []\n",
	})
	refused := resultRunner{err: errors.New(`validation error: binary integrity check failed: cannot resolve "helm"`)}
	want := []ports.MisconfigUnprocessedInput{
		{Path: "chart", Kind: ports.MisconfigInputHelmChart, Reason: helmNotFound},
		{Path: "overlay", Kind: ports.MisconfigInputKustomization, Reason: kustomizeNotFound},
	}
	for name, s := range map[string]*Scanner{
		"sandboxed": New().WithHelmRunner(refused).WithKustomizeRunner(refused),
		"direct":    New().WithHelmDirect().WithKustomizeDirect(),
	} {
		s.helmBin, s.kustomizeBin = "synapse-missing-helm", "synapse-missing-kustomize"
		rep, err := s.ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatalf("%s: ScanConfigsReport: %v", name, err)
		}
		if !reflect.DeepEqual(rep.UnprocessedInputs, want) {
			t.Errorf("%s: unprocessed = %+v, want %+v", name, rep.UnprocessedInputs, want)
		}
	}
}

// A file that is on the PATH and cannot be executed is not reported as missing.
func TestNotStartedReasonFindsUnusableBinary(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plain"), []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for bin, want := range map[string]string{
		"plain": helmNotStarted, filepath.Join(dir, "plain"): helmNotStarted,
		"folder": helmNotFound, "absent": helmNotFound, filepath.Join(dir, "absent"): helmNotFound,
	} {
		if got := notStartedReason(bin, helmNotFound, helmNotStarted); got != want {
			t.Errorf("%s: %q, want %q", bin, got, want)
		}
	}
}

// rootRelDir maps a directory to its root-relative slash path and the root itself to "", whether or not the
// root carries a trailing separator.
func TestRootRelDir(t *testing.T) {
	root := filepath.Join(string(os.PathSeparator)+"srv", "checkouts", "demo")
	for _, tc := range []struct {
		root, dir, want string
	}{
		{root, root, ""},
		{root + string(os.PathSeparator), root, ""},
		{root + string(os.PathSeparator), filepath.Join(root, "charts", "web"), "charts/web"},
		{root, filepath.Join(root, "deploy"), "deploy"},
		{".", "deploy", "deploy"},
		{".", ".", ""},
		{root, filepath.Dir(root), ""},
	} {
		if got := rootRelDir(tc.root, tc.dir); got != tc.want {
			t.Errorf("rootRelDir(%q, %q) = %q, want %q", tc.root, tc.dir, got, tc.want)
		}
	}
}
