package sca

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A full scan of a pnpm lock that requires a remote tarball is partial, names the dependency in its source
// warnings and logs no part of the URL.
func TestPnpmRemoteTarballScanIsPartialAndLogsNoLocator(t *testing.T) {
	const locator = "https://sca-user:sca-secret@10.0.0.5/sca-kit.tgz?sca-query"
	dir := t.TempDir()
	lock := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      arch-kit: {specifier: '` + locator + `', version: '` + locator + `'}
      left-kit: {specifier: 1.0.0, version: 1.0.0}
packages:
  'arch-kit@` + locator + `': {version: 1.2.3}
  left-kit@1.0.0: {}
snapshots:
  'arch-kit@` + locator + `': {}
  left-kit@1.0.0: {}
`
	if err := osWriteFile(dir, "pnpm-lock.yaml", lock); err != nil {
		t.Fatal(err)
	}
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, dir)}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{},
		fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, acquire.New(), &fakeDetector{},
		registry, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	svc.SetLogger(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: dir})
	if err != nil {
		t.Fatal(err)
	}
	requireOutcome(t, result, "dependency_resolution", scanrun.CoveragePartial, scanrun.ReasonDependencyUnresolved)
	if want := "pnpm-lock.yaml requires arch-kit from a remote tarball or git source, which the inventory does not list"; !slices.Contains(result.SourceWarnings, want) {
		t.Errorf("source warnings lack %q", want)
	}
	if len(result.SBOM.Components) != 1 || result.SBOM.Components[0].Name != "left-kit" {
		t.Errorf("%d components, want only left-kit", len(result.SBOM.Components))
	}
	for _, part := range []string{"sca-user", "sca-secret", "10.0.0.5", "sca-kit.tgz", "sca-query"} {
		if strings.Contains(logs.String(), part) {
			t.Errorf("the scan log contains %q", part)
		}
	}
}
