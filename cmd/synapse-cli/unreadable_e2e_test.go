package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/doctor"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
)

// unreadableScan is the part of a --json scan report this test reads.
type unreadableScan struct {
	EngineCoverage struct {
		Status string `json:"status"`
	} `json:"engine_coverage"`
	EngineOutcomes []struct {
		Engine    string `json:"engine"`
		Execution string `json:"execution"`
		Coverage  string `json:"coverage"`
		Reason    string `json:"reason"`
	} `json:"engine_outcomes"`
	SBOM struct {
		Components []struct {
			Name string `json:"name"`
		} `json:"components"`
	} `json:"sbom"`
	Findings       []e2eFinding `json:"findings"`
	SourceWarnings []string     `json:"source_warnings"`
}

func (r unreadableScan) outcome(engine string) string {
	for _, o := range r.EngineOutcomes {
		if o.Engine == engine {
			return o.Execution + "/" + o.Coverage + "/" + o.Reason
		}
	}
	return ""
}

func (r unreadableScan) componentNames() []string {
	var names []string
	for _, c := range r.SBOM.Components {
		names = append(names, c.Name)
	}
	return names
}

func (r unreadableScan) warning(part string) string {
	for _, w := range r.SourceWarnings {
		if strings.Contains(w, part) {
			return w
		}
	}
	return ""
}

// TestScanReportsUnreadableDirectoriesAsPartial runs the real CLI over a tree with three directories this
// process cannot read: src/private and k8s/private, which every source engine reads, and dist/locked, build
// output only the dependency inventory reads. Before #1823 SAST and misconfig reported complete coverage with
// those findings missing, and the inventory failed, so SCA did not run. Now every engine that met an
// unreadable directory completes with what it read, reports partial coverage and names the directories, and
// the readable findings and components are still reported. The same tree made readable is the control: every
// one of those engines is complete there.
func TestScanReportsUnreadableDirectoriesAsPartial(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not block reads on Windows")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeLodashProject(t, project)
	writeFileFindingProject(t, project)
	writeFileFindingProject(t, filepath.Join(project, "src", "private"))
	writeFileFindingProject(t, filepath.Join(project, "k8s", "private"))
	writeMinimistLockfile(t, filepath.Join(project, "dist", "locked"))
	locked := []string{
		filepath.Join(project, "src", "private"), filepath.Join(project, "k8s", "private"), filepath.Join(project, "dist", "locked"),
	}

	control := runUnreadableScan(t, bin, work, project, osvSrv.URL)
	for _, engine := range []string{"inventory", "sast", "secrets", "iac"} {
		if got := control.outcome(engine); got != "completed/complete/" {
			t.Fatalf("readable control: %s outcome %q, want completed/complete", engine, got)
		}
	}
	if names := control.componentNames(); !slices.Contains(names, "lodash") || !slices.Contains(names, "minimist") {
		t.Fatalf("readable control: components %q, want lodash and minimist from dist/locked", names)
	}

	for _, dir := range locked {
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })
		if _, err := os.ReadDir(dir); err == nil {
			t.Skip("mode 000 does not stop this process reading; running as root?")
		}
	}
	scan := runUnreadableScan(t, bin, work, project, osvSrv.URL)
	if scan.EngineCoverage.Status != "partial" {
		t.Fatalf("engine coverage %q, want partial", scan.EngineCoverage.Status)
	}
	for _, engine := range []string{"sast", "secrets", "iac"} {
		if got := scan.outcome(engine); got != "completed/partial/truncated" {
			t.Errorf("%s outcome %q, want completed/partial/truncated", engine, got)
		}
	}
	// The inventory gives the reason it already gives for an unreadable image root-filesystem entry.
	if got := scan.outcome("inventory"); got != "completed/partial/analysis_incomplete" {
		t.Errorf("inventory outcome %q, want completed/partial/analysis_incomplete", got)
	}
	if got := scan.outcome("sca"); got != "completed/complete/" {
		t.Errorf("sca outcome %q: matching must run over the components that were read", got)
	}
	if components := scan.componentNames(); !slices.Contains(components, "lodash") || slices.Contains(components, "minimist") {
		t.Errorf("components %q: want the readable lodash and not minimist from dist/locked", components)
	}
	kinds := map[string]int{}
	for _, f := range scan.Findings {
		kinds[f.Kind]++
	}
	for _, kind := range []string{"sca", "sast", "misconfig", "secret"} {
		if kinds[kind] == 0 {
			t.Errorf("no readable %s finding reported: %v", kind, kinds)
		}
	}
	for part, paths := range map[string]string{
		"the dependency inventory could not read 3 path(s)":        "dist/locked, k8s/private, src/private",
		"static analysis could not read 2 path(s)":                 "k8s/private, src/private",
		"the secret scan could not read 2 path(s)":                 "k8s/private, src/private",
		"the infrastructure-as-code scan could not read 2 path(s)": "k8s/private, src/private",
	} {
		if w := scan.warning(part); !strings.Contains(w, paths) {
			t.Errorf("no warning %q naming %s in %q", part, paths, scan.SourceWarnings)
		}
	}
}

// runUnreadableScan runs the scan and decodes its --json report. Exit code 1 is the --fail-on high gate on
// the lodash advisory, which both runs report.
func runUnreadableScan(t *testing.T, bin, work, project, osvURL string) unreadableScan {
	t.Helper()
	cmd := scanCommand(bin, work, project, osvURL)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitGate {
		t.Fatalf("scan: %v, want exit %d\nstderr: %.4000s", err, exitGate, stderr.String())
	}
	var report unreadableScan
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v\nstderr: %.4000s", err, stderr.String())
	}
	return report
}

// writeMinimistLockfile writes an npm lockfile pinning minimist 1.2.0 into dir.
func writeMinimistLockfile(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	lock := `{"name":"bundle","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"bundle","version":"1.0.0","dependencies":{"minimist":"1.2.0"}},
"node_modules/minimist":{"version":"1.2.0"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
}

// quality, rating and gate report no coverage, so they still fail when code analysis could not read part of
// the tree, now naming the paths. A grade or a passed gate over the readable part would read as a verdict on
// the whole tree.
func TestQualityFailsNamingUnreadablePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not block reads on Windows")
	}
	dir := t.TempDir()
	private := filepath.Join(dir, "src", "private")
	if err := os.MkdirAll(private, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "app.py"), []byte("print(1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(private, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(private, 0o750) })
	if _, err := os.ReadDir(private); err == nil {
		t.Skip("mode 000 does not stop this process reading; running as root?")
	}
	var out bytes.Buffer
	err := runQualityTo(&out, []string{dir})
	if err == nil || !strings.Contains(err.Error(), "could not read 1 path(s) below the target: src/private") {
		t.Fatalf("quality on a tree with an unreadable directory: err=%v", err)
	}
}

// A file SAST reads and code analysis skips as vendored (src/external) must fail rating and gate as well. With
// only the code-analysis gap checked, a mode-000 file holding the one weak hash turned the security grade from
// C to A and the gate from failed to passed.
func TestRatingAndGateFailNamingUnreadableSASTInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not block reads on Windows")
	}
	dir := t.TempDir()
	external := filepath.Join(dir, "src", "external")
	if err := os.MkdirAll(external, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "app.py"), []byte("print(1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(external, "auth.py")
	if err := os.WriteFile(locked, []byte("import hashlib\nh = hashlib.md5(b'x').hexdigest()\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	if _, err := os.ReadFile(locked); err == nil {
		t.Skip("mode 000 does not stop this process reading; running as root?")
	}
	const want = "static analysis could not read 1 path(s) below the target: src/external/auth.py"
	for name, run := range map[string]func([]string) error{"rating": runRating, "gate": runGate} {
		if err := run([]string{dir}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s on a tree with an unreadable SAST input: err=%v, want %q", name, err, want)
		}
	}
}

func TestScannersRejectListOnlyRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix directory search permissions")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
	if _, err := os.Stat(root + string(os.PathSeparator) + "."); err == nil {
		t.Skip("process can traverse mode 0444 directories")
	}
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, scan := range map[string]func() error{
		"doctor":            func() error { _, err := doctor.Probe(ctx, root, doctor.Options{}); return err },
		"sast":              func() error { _, err := sast.New().AnalyzeSourceReport(ctx, root); return err },
		"misconfig":         func() error { _, err := misconfig.New().ScanConfigsReport(ctx, root); return err },
		"inventory":         func() error { _, err := reg.Generate(ctx, root); return err },
		"cache eligibility": func() error { _, _, err := reg.SBOMProducerIdentity(ctx, root); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := scan(); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("list-only root: %v, want permission error", err)
			}
		})
	}
}
