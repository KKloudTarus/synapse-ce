package ownershipcapture

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A vulnerability is routed to the owners of the file its component was read from, so every file name
// the owned SBOM producer reads must count as a manifest. A parser added to the registry fails here until
// its file is accepted.
func TestApplicationManifestAcceptsEveryFileTheOwnedProducerReads(t *testing.T) {
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	markers := reg.MarkerEcosystems()
	if len(markers) == 0 {
		t.Fatal("registry reports no marker file names")
	}
	for name, ecosystem := range markers {
		for _, path := range []string{name, "services/api/" + name} {
			if !applicationManifest(path) {
				t.Errorf("%s (%s) is read by the owned producer but not accepted as a manifest", path, ecosystem)
			}
		}
	}
	// File names are matched without regard to case, as the producer matches them.
	for _, path := range []string{"Package.resolved", "Manifest.toml", "ios/Package.resolved", "Pipfile.lock"} {
		if !applicationManifest(path) {
			t.Errorf("%s not accepted", path)
		}
	}
}

// GitHub Actions are read from workflows under .github/workflows and from composite action manifests,
// recognized by where they sit rather than by name.
func TestApplicationManifestAcceptsGitHubActionsFiles(t *testing.T) {
	for _, path := range []string{
		".github/workflows/ci.yml", ".github/workflows/release.yaml", "/work/repo/.github/workflows/ci.yml",
		"action.yml", "tools/setup/action.yaml",
	} {
		if !applicationManifest(path) {
			t.Errorf("%s not accepted", path)
		}
	}
	for _, path := range []string{
		"config/app.yml", ".github/ci.yml", "docs/workflows/build.yml", ".github/workflows/README.md",
		"node_modules/x/action.yml", "vendor/y/.github/workflows/ci.yml",
	} {
		if applicationManifest(path) {
			t.Errorf("%s accepted", path)
		}
	}
}

func TestOwnershipPathResolvesNewlyAcceptedManifests(t *testing.T) {
	dir := t.TempDir()
	reader := New(nil)
	for _, path := range []string{"web/bun.lock", "web/deno.lock", "app/pubspec.lock", ".github/workflows/ci.yml"} {
		writeCaptureFile(t, dir, path, "fixture")
		for _, raw := range []string{path, filepath.Join(dir, filepath.FromSlash(path))} {
			got, err := reader.OwnershipPath(dir, raw, true)
			if err != nil || got != path {
				t.Errorf("OwnershipPath(%q) = %q, %v; want %q", raw, got, err, path)
			}
		}
	}
	writeCaptureFile(t, dir, "config/app.yml", "fixture")
	if _, err := reader.OwnershipPath(dir, "config/app.yml", true); !errors.Is(err, ports.ErrOwnershipNonManifest) {
		t.Fatalf("config/app.yml: err = %v, want ErrOwnershipNonManifest", err)
	}
}
