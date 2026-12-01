package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// probeTree writes files under a fresh directory and probes it with npm on PATH and no renderers.
func probeTree(t *testing.T, files map[string]string, opts Options) Report {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), content)
	}
	opts.LookPath = fakeLookPath(map[string]string{"npm": "/bin/npm"})
	opts.Version = fakeVersion("9.8.0")
	opts.JavaHomePath = filepath.Join(dir, "missing-java-home")
	rep, err := Probe(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	return rep
}

func manyFiles(files map[string]string, dir string, n int) map[string]string {
	for i := range n {
		files[fmt.Sprintf("%s/f%02d.txt", dir, i)] = "x"
	}
	return files
}

// A build output directory below the root is deferred too: in a workspace member, build/ sorts before
// package.json and would otherwise spend the file budget first.
func TestProbeDefersNestedBuildOutput(t *testing.T) {
	files := map[string]string{"packages/web/package.json": `{"name":"web"}`, "packages/web/package-lock.json": "{}"}
	rep := probeTree(t, manyFiles(files, "packages/web/build/out", 20), Options{MaxFiles: 10})
	for _, name := range []string{"package.json", "package-lock.json"} {
		if !hasMarkerAt(rep.Inventory.Markers, "packages/web/"+name) {
			t.Errorf("markers = %v, want packages/web/%s: the nested build/ used up the budget first", rep.Inventory.Markers, name)
		}
	}
}

// A deferred directory is counted once, when the source walk defers it, not again when its own walk starts.
// The tree is the root, dist/, dist/a.txt and package.json: four entries.
func TestProbeCountsADeferredDirectoryOnce(t *testing.T) {
	files := map[string]string{"package.json": `{"name":"app"}`, "dist/a.txt": "x"}
	if rep := probeTree(t, files, Options{MaxEntries: 4}); rep.Inventory.Truncated {
		t.Fatal("four entries truncated at MaxEntries 4: the deferred directory was counted twice")
	}
	if rep := probeTree(t, files, Options{MaxEntries: 3}); !rep.Inventory.Truncated {
		t.Fatal("four entries were not truncated at MaxEntries 3")
	}
}

// Render inputs count exactly where the misconfig scanner reads them: not under .venv, venv or bin, which it
// skips, and under coverage and .next, which it reads though doctor walks them as build output.
func TestProbeLooksForRenderInputsWhereMisconfigReads(t *testing.T) {
	cases := []struct {
		dir  string
		want bool
	}{
		{"deploy", true}, {"coverage", true}, {".next", true}, {"packages/web", true}, {"coverage/report", true},
		{".venv/lib", false}, {"venv", false}, {"bin", false}, {"packages/web/bin", false},
		{"dist", false}, {"build", false}, {"target", false}, {".gradle", false}, {"__pycache__", false},
		{"node_modules/x", false}, {"vendor/x", false}, {".git/x", false}, {".idea", false},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			rep := probeTree(t, map[string]string{
				tc.dir + "/app/Chart.yaml":             "apiVersion: v2\nname: app\nversion: 0.1.0\n",
				tc.dir + "/overlay/kustomization.yaml": "resources: []\n",
			}, Options{})
			if rep.Inventory.helmInput != tc.want || rep.Inventory.kustomizeInput != tc.want {
				t.Fatalf("helm %v, kustomize %v; want %v for render inputs under %s", rep.Inventory.helmInput, rep.Inventory.kustomizeInput, tc.want, tc.dir)
			}
			if got := dimension(rep, "misconfig").Status == StatusPartial; got != tc.want {
				t.Fatalf("misconfig = %+v; want partial %v with no renderer on PATH", dimension(rep, "misconfig"), tc.want)
			}
		})
	}
}

// Every directory name the misconfig scanner skips is skipped for render inputs, and every build output
// name it reads is searched. Doctor prunes ownsbom.SkipDir first, so .vscode, .hg and .svn, which the
// scanner reads but which hold no charts, are left out.
func TestRenderInputsFollowTheMisconfigSkipList(t *testing.T) {
	names := []string{".git", "node_modules", "vendor", "dist", "build", "target", ".idea", ".gradle", ".venv", "venv", "__pycache__", "bin", "coverage", ".next", "src", "deploy"}
	for _, name := range names {
		if ownsbom.SkipDir(name) && !misconfig.SkipDir(name) {
			t.Fatalf("%s is pruned by doctor but read by misconfig; it needs its own case", name)
		}
		rep := probeTree(t, map[string]string{name + "/app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 0.1.0\n"}, Options{})
		if want := !misconfig.SkipDir(name); rep.Inventory.helmInput != want {
			t.Errorf("chart under %s: helm input %v, want %v (misconfig.SkipDir = %v)", name, rep.Inventory.helmInput, want, misconfig.SkipDir(name))
		}
	}
}

// Running out of budget in build output the scanner reads, or before reaching it, may hide a render input.
// Running out in build output it skips cannot.
func TestProbeMisconfigTruncationFollowsWhatTheScannerReads(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"package.json": `{"name":"app"}`, "package-lock.json": "{}"}
	}
	cases := []struct {
		name  string
		files map[string]string
		want  Status
	}{
		{"truncated inside .next", manyFiles(base(), ".next/cache", 20), StatusPartial},
		{"truncated before coverage was reached", func() map[string]string {
			files := manyFiles(base(), "build/out", 20)
			files["coverage/app/Chart.yaml"] = "apiVersion: v2\nname: app\nversion: 0.1.0\n"
			return files
		}(), StatusPartial},
		{"truncated inside target", manyFiles(base(), "target/debug", 20), StatusFull},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := probeTree(t, tc.files, Options{MaxFiles: 10})
			if !rep.Inventory.Truncated {
				t.Fatal("inventory not truncated; the case exercises nothing")
			}
			if got := dimension(rep, "misconfig"); got.Status != tc.want {
				t.Fatalf("misconfig = %+v, want %s", got, tc.want)
			}
		})
	}
}

// SCA readiness says when the inventory it rests on was truncated. Missing source-tree manifests change what
// the scan needs, so that is partial; build output past the limit is only noted.
func TestProbeSCAReadinessAccountsForTruncation(t *testing.T) {
	locked := func() map[string]string {
		return map[string]string{"package.json": `{"name":"app"}`, "package-lock.json": "{}"}
	}
	cases := []struct {
		name       string
		files      map[string]string
		want       Status
		wantReason string
	}{
		{"source tree truncated after the markers", manyFiles(locked(), "src", 20), StatusPartial, "other dependency manifests may be undiscovered"},
		{"truncated before any marker", manyFiles(map[string]string{"package.json": `{"name":"app"}`}, "a", 20), StatusPartial, "were found before the target inventory was truncated"},
		{"only build output truncated", manyFiles(locked(), "build/out", 20), StatusFull, "build output past the traversal limit was not searched"},
		{"a gap and build output truncated", manyFiles(map[string]string{"package.json": `{"name":"app"}`}, "build/out", 20), StatusPartial, "without a committed npm/yarn/pnpm/bun lockfile; npm is available for transitive resolution; build output past"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := probeTree(t, tc.files, Options{MaxFiles: 10})
			if !rep.Inventory.Truncated {
				t.Fatal("inventory not truncated; the case exercises nothing")
			}
			got := dimension(rep, "sca")
			if got.Status != tc.want || !strings.Contains(got.Reason, tc.wantReason) {
				t.Fatalf("sca = %+v, want %s with %q", got, tc.want, tc.wantReason)
			}
		})
	}
	// Without truncation nothing changes.
	if got := dimension(probeTree(t, locked(), Options{}), "sca"); got.Status != StatusFull || strings.Contains(got.Reason, "truncat") || strings.Contains(got.Reason, "traversal") {
		t.Fatalf("untruncated sca = %+v", got)
	}
}
