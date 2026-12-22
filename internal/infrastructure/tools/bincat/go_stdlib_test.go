package bincat

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestGoReleaseSemver(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"go1.20", "1.20.0", true},
		{"go1.20.1", "1.20.1", true},
		{"go1.21.0", "1.21.0", true},
		{"go1.27.3", "1.27.3", true},
		{"go1.21rc2", "1.21.0-rc.2", true},
		{"go1.19beta1", "1.19.0-beta.1", true},
		{"go1.20.1 X:boringcrypto", "1.20.1", true},
		{" go1.22.5 ", "1.22.5", true},
		{"", "", false},
		{"devel go1.22-1a2b3c4d Tue Jan 2 15:04:05 2024 +0000", "", false},
		{"go1.21.5-custom", "", false},
		{"go1.21.5+vendor", "", false},
		{"go1", "", false},
		{"go1.21.0rc1", "", false},
		{"go01.21.0", "", false},
		{"go1.021.0", "", false},
		{"go1.21.0.1", "", false},
		{"1.21.0", "", false},
		{"gox.27.0", "", false},
		{"go1.21rc", "", false},
	} {
		got, ok := goReleaseSemver(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("goReleaseSemver(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// Module matching keeps its result: the standard library is a separate component, so the module set a binary
// yields is the same with or without a Go version in its build information.
func TestBuildInfoModulesIgnoreGoVersion(t *testing.T) {
	deps := []*debug.Module{{Path: "github.com/gin-gonic/gin", Version: "v1.9.1"}}
	collect := func(goVersion string) []string {
		var purls []string
		buildInfoComponents(&debug.BuildInfo{GoVersion: goVersion, Main: debug.Module{Path: "example.com/app", Version: "(devel)"}, Deps: deps},
			func(c sbom.Component) bool {
				purls = append(purls, c.PURL)
				return true
			})
		return purls
	}
	with, without := collect("go1.21.3"), collect("")
	if !slices.Equal(with, without) || !slices.Equal(with, []string{"pkg:golang/github.com/gin-gonic/gin@v1.9.1"}) {
		t.Fatalf("modules with a Go version = %q, without = %q", with, without)
	}
}

// goBinaryWithVersion copies the running test binary and rewrites the Go version recorded in its build
// information to version, which must have the same length as runtime.Version().
func goBinaryWithVersion(t *testing.T, dst, version string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Skipf("cannot locate test binary: %v", err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Skipf("cannot read test binary: %v", err)
	}
	magic := []byte("\xff Go buildinf:")
	start := bytes.Index(data, magic)
	if start < 0 {
		t.Skip("test binary carries no build information")
	}
	current := []byte(runtime.Version())
	at := bytes.Index(data[start:], current)
	if at < 0 || at > 64 {
		t.Skip("cannot locate the Go version in the build information header")
	}
	at += start
	patched := slices.Clone(data)
	copy(patched[at:at+len(current)], version)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, patched, 0o755); err != nil {
		t.Fatal(err)
	}
}

func stdlibAdvisory(id, introduced, fixed string) advisory.Advisory {
	return advisory.Advisory{
		ID: id, Summary: id + " in the standard library", CVSSScore: 7.5,
		Affected: []advisory.AffectedPackage{{
			Ecosystem: "Go", Package: "stdlib", FixedVersion: fixed,
			Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: introduced}, {Fixed: fixed}}}},
		}},
	}
}

func stdlibScan(t *testing.T, root string) *sca.ScanResult {
	t.Helper()
	ctx := context.Background()
	e, err := engagement.New("e1", "", "test", "", time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	e.Scope = engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetRepo, Value: "myrepo"}}}
	repo := memory.NewEngagementRepository()
	if err := repo.Create(ctx, e); err != nil {
		t.Fatal(err)
	}
	store := memory.NewAdvisoryStore()
	for _, a := range []advisory.Advisory{
		stdlibAdvisory("GO-2099-0001", "0", "1.21.4"),
		stdlibAdvisory("GO-2099-0002", "1.22.0", "1.22.6"),
	} {
		if err := store.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	svc := sca.NewService(repo, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{},
		catalogAcceptanceClock{}, catalogAcceptanceAudit{}, shared.SeverityLow, 0,
		catalogAcceptanceAcquirer{dir: t.TempDir(), root: root}, catalogAcceptanceDetector{}, registry,
		[]ports.DetectionSource{ownadvisory.New(store)}, nil, license.New(), nil)
	svc.SetInstalledPackageCataloger(Cataloger{})
	result, err := svc.Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func scaOutcome(t *testing.T, result *sca.ScanResult) scanrun.EngineOutcome {
	t.Helper()
	for _, outcome := range result.EngineOutcomes {
		if outcome.Engine == "sca" {
			return outcome
		}
	}
	t.Fatalf("missing sca outcome in %+v", result.EngineOutcomes)
	return scanrun.EngineOutcome{}
}

// Each Go binary's standard library is matched at its own Go version, binaries sharing a version share one
// component with both paths, and a binary whose Go version is not a release is disclosed as not assessed.
func TestGoStdlibMatchedPerBinaryAndDisclosedWhenUnassessed(t *testing.T) {
	if len(runtime.Version()) != len("go1.21.3") {
		t.Skipf("the version rewrite needs an 8-byte Go version, have %q", runtime.Version())
	}
	root := t.TempDir()
	goBinaryWithVersion(t, filepath.Join(root, "usr", "bin", "old"), "go1.21.3")
	goBinaryWithVersion(t, filepath.Join(root, "opt", "app", "old-copy"), "go1.21.3")
	goBinaryWithVersion(t, filepath.Join(root, "usr", "bin", "new"), "go1.22.5")

	clean := stdlibScan(t, root)
	if outcome := scaOutcome(t, clean); outcome.Coverage != scanrun.CoverageComplete {
		t.Fatalf("release-only image: sca outcome = %+v, warnings = %q", outcome, clean.SourceWarnings)
	}

	goBinaryWithVersion(t, filepath.Join(root, "usr", "local", "bin", "custom"), "gox.27.0")
	result := stdlibScan(t, root)

	stdlib := map[string][]string{}
	for _, c := range result.SBOM.Components {
		if c.Name == "stdlib" {
			stdlib[c.PURL] = c.Locations
		}
	}
	if len(stdlib) != 2 {
		t.Fatalf("stdlib components = %v", stdlib)
	}
	if locs := stdlib["pkg:golang/stdlib@1.21.3"]; len(locs) != 2 || !strings.HasSuffix(locs[0], "/opt/app/old-copy") || !strings.HasSuffix(locs[1], "/usr/bin/old") {
		t.Fatalf("1.21.3 locations = %q", locs)
	}
	if locs := stdlib["pkg:golang/stdlib@1.22.5"]; len(locs) != 1 || !strings.HasSuffix(locs[0], "/usr/bin/new") {
		t.Fatalf("1.22.5 locations = %q", locs)
	}

	got := map[string]string{}
	for _, v := range result.Vulnerabilities {
		if v.Component == "stdlib" {
			got[v.ID+"@"+v.Version] = v.FixedVersion
		}
	}
	want := map[string]string{"GO-2099-0001@1.21.3": "1.21.4", "GO-2099-0002@1.22.5": "1.22.6"}
	if len(got) != len(want) {
		t.Fatalf("stdlib vulnerabilities = %v, want %v", got, want)
	}
	for k, fixed := range want {
		if got[k] != fixed {
			t.Fatalf("stdlib vulnerabilities = %v, want %v", got, want)
		}
	}

	outcome := scaOutcome(t, result)
	if outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonAnalysisIncomplete {
		t.Fatalf("sca outcome = %+v", outcome)
	}
	var disclosed bool
	for _, w := range result.SourceWarnings {
		if strings.Contains(w, "Go standard library not assessed in 1 binary") && strings.Contains(w, "/usr/local/bin/custom") {
			disclosed = true
		}
	}
	if !disclosed {
		t.Fatalf("no standard library disclosure in %q", result.SourceWarnings)
	}
}
