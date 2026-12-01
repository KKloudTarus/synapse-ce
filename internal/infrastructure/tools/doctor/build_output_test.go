package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// buildOutputDirs are the directories doctor used to prune although the owned SBOM producer, which prunes
// only ownsbom.SkipDir, reads the lockfiles in them.
var buildOutputDirs = []string{"dist", "build", "target", "coverage", ".next", ".gradle", "__pycache__"}

// acquireAndProbe runs one tree through the acquirer, whose result feeds scan completeness, and through
// doctor, with npm on PATH.
func acquireAndProbe(t *testing.T, files map[string]string, opts Options) (*ports.Workspace, Report) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), content)
	}
	ws, err := acquire.New().Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetLocal, Value: dir})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	opts.LookPath = fakeLookPath(map[string]string{"npm": "/bin/npm"})
	opts.Version = fakeVersion("9.8.0")
	opts.JavaHomePath = filepath.Join(dir, "missing-java-home")
	rep, err := Probe(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	return ws, rep
}

// A bun.lockb under build output or a cache marks the scan incomplete, so doctor must name it too.
func TestDoctorAndAcquirerAgreeOnBinaryLockfilesUnderBuildOutput(t *testing.T) {
	for _, dir := range append(slices.Clone(buildOutputDirs), "packages/web/dist") {
		t.Run(dir, func(t *testing.T) {
			lockb := dir + "/x/bun.lockb"
			ws, rep := acquireAndProbe(t, map[string]string{
				"package.json": `{"name":"app"}`, "bun.lock": "{}",
				dir + "/x/package.json": `{"name":"x"}`, lockb: agreementBinaryLock,
			}, Options{})
			if !slices.Contains(ws.UnresolvedEcosystems, "bun") {
				t.Fatalf("acquirer unresolved = %v, want bun: the scan reads %s", ws.UnresolvedEcosystems, lockb)
			}
			if got := rep.Inventory.unreadBunLockfiles; !slices.Equal(got, []string{lockb}) {
				t.Errorf("doctor unread bun.lockb = %v, want [%s]", got, lockb)
			}
			if sca := dimension(rep, "sca"); sca.Status != StatusPartial {
				t.Errorf("doctor sca = %s (%s), want partial like the scan", sca.Status, sca.Reason)
			}
		})
	}
}

// Inside build output, the directories the owned SBOM producer prunes are still pruned.
func TestDoctorAndAcquirerSkipVendoredTreesUnderBuildOutput(t *testing.T) {
	for _, dir := range []string{"dist/node_modules", "build/vendor", ".next/.git"} {
		t.Run(dir, func(t *testing.T) {
			ws, rep := acquireAndProbe(t, map[string]string{
				"package.json": `{"name":"app"}`, "bun.lock": "{}",
				dir + "/x/package.json": `{"name":"x"}`, dir + "/x/bun.lockb": agreementBinaryLock,
			}, Options{})
			if slices.Contains(ws.UnresolvedEcosystems, "bun") {
				t.Fatalf("acquirer unresolved = %v, want no bun: %s is pruned", ws.UnresolvedEcosystems, dir)
			}
			if got := rep.Inventory.unreadBunLockfiles; len(got) != 0 {
				t.Errorf("doctor unread bun.lockb = %v, want none: %s is pruned", got, dir)
			}
		})
	}
}

// A lockfile under build output is read by the scan, so doctor must not tell the user to commit one.
func TestDoctorAndAcquirerAgreeOnLockfilesUnderBuildOutput(t *testing.T) {
	for _, dir := range buildOutputDirs {
		for _, lock := range []string{"package-lock.json", "bun.lock"} {
			t.Run(dir+"/"+lock, func(t *testing.T) {
				ws, rep := acquireAndProbe(t, map[string]string{
					"package.json":        `{"name":"app"}`,
					dir + "/package.json": `{"name":"tooling"}`,
					dir + "/" + lock:      "{}",
				}, Options{})
				if !slices.Contains(ws.Lockfiles, lock) {
					t.Fatalf("acquirer lockfiles = %v, want %s", ws.Lockfiles, lock)
				}
				if !hasMarker(rep.Inventory.Markers, lock) {
					t.Errorf("doctor markers = %v, want %s/%s", rep.Inventory.Markers, dir, lock)
				}
				if sca := dimension(rep, "sca"); sca.Status != StatusFull {
					t.Errorf("doctor sca = %s (%s), want full: the scan reads %s/%s", sca.Status, sca.Reason, dir, lock)
				}
			})
		}
	}
}

// Build output is walked for dependency markers only. The misconfig scanner skips dist, build, target,
// .gradle and __pycache__, so a kustomization or chart there needs no renderer, and generated code is not
// counted as a source language.
func TestProbeReadsBuildOutputForDependencyMarkersOnly(t *testing.T) {
	files := map[string]string{
		"package.json": `{"name":"app"}`, "package-lock.json": "{}",
		"dist/package-lock.json":      "{}",
		"dist/kustomization.yaml":     "resources: []\n",
		"build/chart/Chart.yaml":      "apiVersion: v2\nname: c\nversion: 0.1.0\n",
		"dist/app.js":                 "console.log(1)\n",
		"target/classes/Main.java":    "class Main {}\n",
		"__pycache__/mod.cpython.pyc": "x",
	}
	_, rep := acquireAndProbe(t, files, Options{})
	if !hasMarkerAt(rep.Inventory.Markers, "dist/package-lock.json") {
		t.Errorf("markers = %v, want dist/package-lock.json", rep.Inventory.Markers)
	}
	if rep.Inventory.helmInput || rep.Inventory.kustomizeInput {
		t.Errorf("render inputs under build output were counted: helm %v, kustomize %v", rep.Inventory.helmInput, rep.Inventory.kustomizeInput)
	}
	if mc := dimension(rep, "misconfig"); mc.Status != StatusFull {
		t.Errorf("misconfig = %s (%s), want full: no render input outside build output", mc.Status, mc.Reason)
	}
	// Only the root package.json and package-lock.json count: every other file is build output.
	if want := []Language{{Name: "Config", Files: 2}}; !slices.Equal(rep.Inventory.Languages, want) {
		t.Errorf("languages = %v, want %v", rep.Inventory.Languages, want)
	}
}

// Build output is walked after the source tree, so a large one cannot spend the file budget before the
// source tree's markers are seen. Running out inside it truncates the inventory, but render inputs are
// never looked for there, so misconfig readiness does not say renderer requirements may be undiscovered.
func TestProbeBuildOutputCannotCrowdOutTheSourceTree(t *testing.T) {
	files := map[string]string{"package.json": `{"name":"app"}`, "package-lock.json": "{}"}
	for i := range 20 {
		files[fmt.Sprintf("build/out/f%02d.txt", i)] = "x"
	}
	_, rep := acquireAndProbe(t, files, Options{MaxFiles: 10})
	for _, name := range []string{"package.json", "package-lock.json"} {
		if !hasMarker(rep.Inventory.Markers, name) {
			t.Errorf("markers = %v, want %s: build output used up the budget first", rep.Inventory.Markers, name)
		}
	}
	if !rep.Inventory.Truncated {
		t.Errorf("inventory not truncated, but 20 files under build/ exceed MaxFiles 10")
	}
	if mc := dimension(rep, "misconfig"); mc.Status != StatusFull {
		t.Errorf("misconfig = %s (%s), want full: the source tree was walked completely", mc.Status, mc.Reason)
	}
}

func hasMarkerAt(markers []MarkerHit, path string) bool {
	for _, m := range markers {
		if m.Path == path {
			return true
		}
	}
	return false
}
