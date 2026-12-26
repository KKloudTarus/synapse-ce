package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// failReads makes the directories named in unreadable (relative to the target, slash-separated) fail to
// read, in the order filepath.WalkDir reports a failed read: the directory is announced without an error,
// then again with the error, and its entries are never visited. File permissions would not do, since a
// process running as root reads every directory.
func failReads(t *testing.T, unreadable map[string]error) {
	t.Helper()
	original := walkDir
	t.Cleanup(func() { walkDir = original })
	walkDir = func(tree fs.FS, start string, fn fs.WalkDirFunc) error {
		return original(tree, start, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d == nil || !d.IsDir() {
				return fn(path, d, err)
			}
			readErr, fails := unreadable[path]
			if !fails {
				return fn(path, d, nil)
			}
			if first := fn(path, d, nil); first != nil {
				return first
			}
			if second := fn(path, d, readErr); second != nil {
				return second
			}
			return filepath.SkipDir
		})
	}
}

func probeTreeResult(t *testing.T, files map[string]string, opts Options) (Report, error) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), content)
	}
	opts.LookPath = fakeLookPath(map[string]string{"npm": "/bin/npm"})
	opts.Version = fakeVersion("9.8.0")
	opts.JavaHomePath = filepath.Join(dir, "missing-java-home")
	return Probe(context.Background(), dir, opts)
}

func lockedApp() map[string]string {
	return map[string]string{"package.json": `{"name":"app"}`, "package-lock.json": "{}", "src/private/a.txt": "x", "src/ok/b.go": "package b\n"}
}

// A directory doctor cannot read is a gap it reports, not a reason to report nothing. The scan completes on
// the same tree with partial engine coverage.
func TestProbeReportsAnUnreadableSourceDirectory(t *testing.T) {
	failReads(t, map[string]error{"src/private": fs.ErrPermission})
	rep, err := probeTreeResult(t, lockedApp(), Options{})
	if err != nil {
		t.Fatalf("an unreadable directory failed the probe: %v", err)
	}
	if got := rep.Inventory.Unreadable; len(got) != 1 || got[0] != "src/private" || rep.Inventory.UnreadableTotal != 1 {
		t.Fatalf("unreadable = %v (total %d), want [src/private] (1)", got, rep.Inventory.UnreadableTotal)
	}
	if !hasMarker(rep.Inventory.Markers, "package-lock.json") {
		t.Fatalf("markers = %v: the rest of the tree was not read", rep.Inventory.Markers)
	}
	sca := dimension(rep, "sca")
	if sca.Status != StatusPartial || !strings.Contains(sca.Reason, "1 path could not be read (first: src/private)") || !strings.Contains(sca.NextStep, "readable") {
		t.Errorf("sca = %+v, want partial naming src/private with a next step", sca)
	}
	misconfig := dimension(rep, "misconfig")
	if misconfig.Status != StatusPartial || !strings.Contains(misconfig.Reason, "1 path the misconfig scanner reads could not be read (first: src/private)") {
		t.Errorf("misconfig = %+v, want partial naming src/private", misconfig)
	}
}

// The owned SBOM walk reads build output for lockfiles and skips a directory it cannot read, so the scan's
// inventory is partial: SCA is partial, unlike a truncation that only stopped doctor in build output. The
// misconfig scanner skips dist, so misconfig is not affected.
func TestProbeUnreadableBuildOutputDirectoryLeavesSCAPartial(t *testing.T) {
	failReads(t, map[string]error{"dist/locked": fs.ErrPermission})
	files := lockedApp()
	files["dist/locked/x.txt"] = "x"
	rep, err := probeTreeResult(t, files, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	sca := dimension(rep, "sca")
	if sca.Status != StatusPartial || !strings.Contains(sca.Reason, "1 path could not be read (first: dist/locked)") || !strings.Contains(sca.NextStep, "readable") {
		t.Errorf("sca = %+v, want partial naming dist/locked with a next step", sca)
	}
	if got := dimension(rep, "misconfig"); got.Status != StatusFull {
		t.Errorf("misconfig = %+v, want full: the scanner skips dist", got)
	}
}

// coverage is build output to doctor but a directory the scanner reads.
func TestProbeUnreadableCoverageDirectoryLeavesMisconfigPartial(t *testing.T) {
	failReads(t, map[string]error{"coverage/private": fs.ErrPermission})
	files := lockedApp()
	files["coverage/private/x.txt"] = "x"
	rep, err := probeTreeResult(t, files, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got := dimension(rep, "misconfig"); got.Status != StatusPartial || !strings.Contains(got.Reason, "first: coverage/private") {
		t.Errorf("misconfig = %+v, want partial naming coverage/private", got)
	}
	if got := dimension(rep, "sca"); got.Status != StatusPartial {
		t.Errorf("sca = %+v, want partial: the SBOM walk reads coverage", got)
	}
}

func TestProbeStillFailsWhenTheTargetItselfCannotBeRead(t *testing.T) {
	failReads(t, map[string]error{".": fs.ErrPermission})
	if _, err := probeTreeResult(t, lockedApp(), Options{}); err == nil || !strings.Contains(err.Error(), "doctor inventory") {
		t.Fatalf("err = %v, want the target's own failure", err)
	}
}

func TestProbeIgnoresADirectoryThatVanishedDuringTheWalk(t *testing.T) {
	failReads(t, map[string]error{"src/private": fs.ErrNotExist})
	rep, err := probeTreeResult(t, lockedApp(), Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if rep.Inventory.UnreadableTotal != 0 || len(rep.Inventory.Unreadable) != 0 {
		t.Fatalf("a vanished directory was reported: %v", rep.Inventory.Unreadable)
	}
	if got := dimension(rep, "sca"); got.Status != StatusFull || strings.Contains(got.Reason, "read") {
		t.Fatalf("sca = %+v, want full without a note", got)
	}
}

func TestProbeCapsTheNamedUnreadableDirectories(t *testing.T) {
	unreadable := map[string]error{}
	files := lockedApp()
	for i := range 25 {
		name := fmt.Sprintf("u%02d", i)
		unreadable[name] = fs.ErrPermission
		files[name+"/x.txt"] = "x"
	}
	failReads(t, unreadable)
	rep, err := probeTreeResult(t, files, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(rep.Inventory.Unreadable) != ports.MaxUnreadablePaths || rep.Inventory.UnreadableTotal != 25 {
		t.Fatalf("named %d of %d, want %d of 25", len(rep.Inventory.Unreadable), rep.Inventory.UnreadableTotal, ports.MaxUnreadablePaths)
	}
	if got := dimension(rep, "sca").Reason; !strings.Contains(got, "25 paths could not be read (first: u00)") {
		t.Fatalf("sca reason = %q", got)
	}
}

// Nothing found in a tree part of which could not be read is not "no dependency manifests".
func TestProbeNoMarkersAndAnUnreadableDirectoryIsPartial(t *testing.T) {
	failReads(t, map[string]error{"private": fs.ErrPermission})
	rep, err := probeTreeResult(t, map[string]string{"private/x.txt": "x", "readme.md": "x"}, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	got := dimension(rep, "sca")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "no supported dependency manifests or lockfiles were found; 1 path could not be read") {
		t.Fatalf("sca = %+v, want partial rather than unavailable", got)
	}
}

// A missing renderer and an unreadable directory are both said.
func TestProbeMissingRendererAndAnUnreadableDirectoryAreBothSaid(t *testing.T) {
	failReads(t, map[string]error{"src/private": fs.ErrPermission})
	files := lockedApp()
	files["deploy/kustomization.yaml"] = "resources: []\n"
	rep, err := probeTreeResult(t, files, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	got := dimension(rep, "misconfig")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "required renderers are missing or unusable: kustomize") ||
		!strings.Contains(got.Reason, "first: src/private") || !strings.Contains(got.NextStep, "Install or repair kustomize") || !strings.Contains(got.NextStep, "Also make the unreadable paths readable") {
		t.Fatalf("misconfig = %+v", got)
	}
}

// The report names unreadable directories only when there are some.
func TestInventoryJSONNamesUnreadableDirectoriesOnlyWhenThereAreSome(t *testing.T) {
	clean, err := json.Marshal(Inventory{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(clean), "unreadable") {
		t.Fatalf("a clean inventory names unreadable directories: %s", clean)
	}
	withSome, err := json.Marshal(Inventory{Unreadable: []string{"a"}, UnreadableTotal: 3})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(withSome), `"unreadable":["a"]`) || !strings.Contains(string(withSome), `"unreadable_total":3`) {
		t.Fatalf("inventory JSON = %s", withSome)
	}
}

// A gap SCA already has, a package.json without a lockfile, keeps its own advice and gains the unreadable
// directory's.
func TestProbeSCAGapAndAnUnreadableDirectoryKeepBothAdvices(t *testing.T) {
	failReads(t, map[string]error{"src/private": fs.ErrPermission})
	rep, err := probeTreeResult(t, map[string]string{"package.json": `{"name":"app"}`, "src/private/a.txt": "x", "src/ok/b.go": "package b\n"}, Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	got := dimension(rep, "sca")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "package.json found without a committed") ||
		!strings.Contains(got.Reason, "1 path could not be read (first: src/private)") ||
		!strings.Contains(got.NextStep, "Commit a lockfile") || !strings.Contains(got.NextStep, "Also make the unreadable paths readable") {
		t.Fatalf("sca = %+v, want the lockfile gap with the unreadable directory's reason and advice", got)
	}
}

// Each in-process scanner skips its own directory names, so an unreadable directory leaves partial exactly the
// dimensions whose scanner reads it. A scan of the same tree misses the files there, and each of those engines
// reports partial coverage naming the directory.
func TestProbeUnreadableDirectoryLeavesPartialEveryScannerThatReadsIt(t *testing.T) {
	tests := []struct {
		dir                                  string
		sast, secret, misconfig, codeQuality bool // whether that scanner reads dir
	}{
		{dir: "src/private", sast: true, secret: true, misconfig: true, codeQuality: true},
		{dir: "dist/locked"},
		{dir: "coverage/private", sast: true, secret: true, misconfig: true, codeQuality: true},
		{dir: ".gradle/private", sast: true, codeQuality: true},
		{dir: "bin/private", sast: true, codeQuality: true},
		{dir: ".terraform/private", sast: true, misconfig: true, codeQuality: true},
		{dir: ".tox/private", secret: true, misconfig: true},
		{dir: ".vscode/private", sast: true, secret: true, misconfig: true},
		{dir: "third_party/private", secret: true, misconfig: true, codeQuality: true},
		{dir: "src/bin/private", sast: true, codeQuality: true},
		{dir: "pkg/x/third_party/y", secret: true, misconfig: true, codeQuality: true},
	}
	for _, tc := range tests {
		t.Run(tc.dir, func(t *testing.T) {
			failReads(t, map[string]error{tc.dir: fs.ErrPermission})
			files := lockedApp()
			files[tc.dir+"/x.go"] = "package x\n"
			// No sidecar, on every platform: code quality is partial for that alone, and only its reason
			// shows whether the unreadable directory counted.
			rep, err := probeTreeResult(t, files, Options{SidecarPath: filepath.Join(t.TempDir(), "missing-synapse-ast")})
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			for name, reads := range map[string]bool{"sast": tc.sast, "secret": tc.secret, "misconfig": tc.misconfig, "code-quality": tc.codeQuality} {
				got := dimension(rep, name)
				named := strings.Contains(got.Reason, "could not be read (first: "+tc.dir+")")
				switch {
				case reads && (got.Status != StatusPartial || !named || !strings.Contains(got.NextStep, "readable")):
					t.Errorf("%s = %+v, want partial naming %s with a next step", name, got, tc.dir)
				case !reads && (named || name != "code-quality" && got.Status != StatusFull):
					t.Errorf("%s = %+v, want it unaffected: the scanner skips %s", name, got, tc.dir)
				}
			}
		})
	}
}

// With the sidecar, code quality is full until a directory its analysis reads cannot be read.
func TestProbeUnreadableDirectoryLeavesCodeQualityPartialWithTheSidecar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("doctor accepts a sidecar path only with an execute bit, which Windows does not report")
	}
	sidecar := filepath.Join(t.TempDir(), "synapse-ast")
	if err := os.WriteFile(sidecar, []byte("#!/bin/sh\necho '{\"functions\":[]}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := dimension(probeTree(t, lockedApp(), Options{SidecarPath: sidecar}), "code-quality"); got.Status != StatusFull {
		t.Fatalf("code-quality = %+v, want full with the sidecar and every directory readable", got)
	}
	failReads(t, map[string]error{"src/private": fs.ErrPermission})
	rep, err := probeTreeResult(t, lockedApp(), Options{SidecarPath: sidecar})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	got := dimension(rep, "code-quality")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "synapse-ast sidecar was found") ||
		!strings.Contains(got.Reason, "1 path code-quality analysis reads could not be read (first: src/private)") ||
		got.NextStep != "Make the unreadable paths readable, or run doctor as a user that can read them." {
		t.Fatalf("code-quality = %+v, want partial naming src/private", got)
	}
}

// Without the sidecar, code quality keeps the sidecar's reason and advice and gains the unreadable directory's.
func TestProbeCodeQualityKeepsTheSidecarAdviceBesideAnUnreadableDirectory(t *testing.T) {
	failReads(t, map[string]error{"src/private": fs.ErrPermission})
	rep, err := probeTreeResult(t, lockedApp(), Options{SidecarPath: filepath.Join(t.TempDir(), "missing-synapse-ast")})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	got := dimension(rep, "code-quality")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "synapse-ast sidecar was not found") ||
		!strings.Contains(got.Reason, "1 path code-quality analysis reads could not be read (first: src/private)") ||
		!strings.Contains(got.NextStep, "SYNAPSE_AST_BIN") || !strings.Contains(got.NextStep, "Also make the unreadable paths readable") {
		t.Fatalf("code-quality = %+v, want the sidecar gap with the unreadable directory's reason and advice", got)
	}
}

func TestProbeReadabilityUsesTheFilesEachScannerReads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission modes")
	}
	for _, tc := range []struct {
		path     string
		content  string
		affected []string
	}{
		{"src/locked.py", "data", []string{"sast", "secret", "code-quality"}},
		{"infra/locked.yaml", "data", []string{"sast", "secret", "code-quality", "misconfig"}},
		{"chart/Chart.yaml", "type: library\n", []string{"sast", "secret", "code-quality", "misconfig"}},
		{".vscode/package-lock.json", "data", []string{"sast", "secret", "misconfig"}},
		{"dist/package-lock.json", "data", []string{"sca"}},
		{"dist/locked.txt", "data", nil},
		{"infra/empty.yaml", "", []string{"code-quality"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "package-lock.json"), "{}")
			target := filepath.Join(root, filepath.FromSlash(tc.path))
			writeFile(t, target, tc.content)
			if err := os.Chmod(target, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
			if f, err := os.Open(target); err == nil {
				_ = f.Close()
				t.Skip("process can read mode 000 files")
			}
			rep, err := Probe(context.Background(), root, Options{LookPath: fakeLookPath(nil)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Inventory.UnreadableTotal != 1 || len(rep.Inventory.Unreadable) != 1 || rep.Inventory.Unreadable[0] != tc.path {
				t.Fatalf("unreadable: %+v", rep.Inventory)
			}
			for _, d := range rep.Dimensions {
				affected := slices.Contains(tc.affected, d.Dimension)
				if strings.Contains(d.Reason, tc.path) != affected || affected && d.Status != StatusPartial {
					t.Errorf("%s: %+v, affected=%v", tc.path, d, affected)
				}
			}
		})
	}
}

func TestProbeCannotSearchListOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission modes")
	}
	root := t.TempDir()
	name := filepath.Join(root, "private")
	if err := os.Mkdir(name, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(name, 0o700) })
	if _, err := os.Stat(name + string(os.PathSeparator) + "."); err == nil {
		t.Skip("process can search mode 0444 directories")
	}
	rep, err := Probe(context.Background(), root, Options{LookPath: fakeLookPath(nil)})
	if err != nil || rep.Inventory.UnreadableTotal != 1 || !slices.Contains(rep.Inventory.Unreadable, "private") {
		t.Fatalf("inventory=%+v, err=%v", rep.Inventory, err)
	}
}

func TestProbeRejectsSymlinkToDirectoryRoot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := Probe(context.Background(), path, Options{LookPath: fakeLookPath(nil)}); err == nil {
		t.Fatal("doctor accepted a root symlink as an empty inventory")
	}
}

func TestDoctorChecksExtensionlessNginxSiteAtScanRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "sites-enabled")
	path := filepath.Join(root, "example")
	writeFile(t, path, "server { listen 80; }")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("process can read mode 000 files")
	}

	rep, err := Probe(t.Context(), root, Options{LookPath: fakeLookPath(nil)})
	if err != nil {
		t.Fatal(err)
	}
	got := dimension(rep, "misconfig")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "first: example)") {
		t.Fatalf("extensionless Nginx site: %+v", got)
	}
}

func TestProbeUnreadableKustomizationIsARenderGap(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "Kustomization")
	if err := os.WriteFile(path, []byte("resources: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })
	if f, err := os.Open(path); err == nil {
		_ = f.Close()
		t.Skip("test requires effective denial of read access")
	}
	rep, err := Probe(t.Context(), root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := dimension(rep, "misconfig")
	if got.Status != StatusPartial || !strings.Contains(got.Reason, "Kustomization") {
		t.Fatalf("unreadable renderer descriptor: %+v", got)
	}
}

type replacedChartEntry struct {
	fs.DirEntry
	replace func()
}

func (d replacedChartEntry) Name() string {
	d.replace()
	return d.DirEntry.Name()
}

func TestDoctorUsesVerifiedChartMetadata(t *testing.T) {
	root := t.TempDir()
	chart := filepath.Join(root, "Chart.yaml")
	writeFile(t, chart, "type: application\n")
	replacement := filepath.Join(t.TempDir(), "replacement.yaml")
	writeFile(t, replacement, "type: library\n")

	// Swap two ordinary local files after the access probe. The replacement must not
	// erase the renderer requirement for the chart doctor already opened.
	original := walkDir
	t.Cleanup(func() { walkDir = original })
	swapped := false
	walkDir = func(tree fs.FS, start string, visit fs.WalkDirFunc) error {
		return original(tree, start, func(path string, entry fs.DirEntry, err error) error {
			if path == "Chart.yaml" && err == nil {
				entry = replacedChartEntry{entry, func() {
					if !swapped {
						if err := os.Rename(replacement, chart); err != nil {
							t.Fatal(err)
						}
						swapped = true
					}
				}}
			}
			return visit(path, entry, err)
		})
	}
	report, err := Probe(t.Context(), root, Options{LookPath: fakeLookPath(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if got := dimension(report, "misconfig"); !swapped || got.Status != StatusPartial || !strings.Contains(strings.ToLower(got.NextStep), "helm") {
		t.Fatalf("swapped=%t, misconfig=%+v", swapped, got)
	}
}

func TestProbeKeepsItsOpenedRootDuringBothWalks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows pins an open directory in place")
	}
	root := filepath.Join(t.TempDir(), "checkout")
	writeFile(t, filepath.Join(root, "package.json"), `{"workspaces":["dist"]}`)
	writeFile(t, filepath.Join(root, "bun.lock"), "{}")
	writeFile(t, filepath.Join(root, "dist", "bun.lockb"), "data")
	writeFile(t, filepath.Join(root, "dist", "package-lock.json"), "{}")

	// Simulate a checkout rotation. Both passes must use the directory doctor opened.
	old := root + "-previous"
	original := walkDir
	t.Cleanup(func() { walkDir = original })
	calls := 0
	walkDir = func(tree fs.FS, start string, visit fs.WalkDirFunc) error {
		if calls == 0 {
			if err := os.Rename(root, old); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(root, "requirements.txt"), "")
			writeFile(t, filepath.Join(root, "dist", "Cargo.lock"), "")
		}
		calls++
		return original(tree, start, visit)
	}
	rep, err := Probe(t.Context(), root, Options{LookPath: fakeLookPath(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !hasMarker(rep.Inventory.Markers, "package.json") || !hasMarker(rep.Inventory.Markers, "package-lock.json") || len(rep.Inventory.Markers) != 3 || len(rep.Inventory.unreadBunLockfiles) != 0 {
		t.Fatalf("walks=%d, inventory=%+v", calls, rep.Inventory)
	}
}
