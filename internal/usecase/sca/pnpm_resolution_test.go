package sca

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func osWriteFile(dir, name, body string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
}

// flagSBOM returns a producer whose document carries UnresolvedRequiredSelection when flagged.
type flagSBOM struct {
	flag     bool
	warnings []string
}

func (g flagSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	doc := &sbom.SBOM{TargetRef: ref, Warnings: append([]string(nil), g.warnings...)}
	doc.UnresolvedRequiredSelection = g.flag
	return doc, nil
}

func engineOutcomeOf(t *testing.T, result *ScanResult, engine string) scanrun.EngineOutcome {
	t.Helper()
	outcome, ok := result.engineOutcome(engine)
	if !ok {
		t.Fatalf("no %s engine outcome recorded", engine)
	}
	return outcome
}

func requireOutcome(t *testing.T, result *ScanResult, engine string, coverage scanrun.CoverageStatus, reason scanrun.EngineReason) {
	t.Helper()
	outcome := engineOutcomeOf(t, result, engine)
	if outcome.Coverage != coverage || outcome.Reason != reason {
		t.Fatalf("%s outcome = %+v, want coverage %s reason %q", engine, outcome, coverage, reason)
	}
}

// A missing required pnpm root selection must make dependency resolution partial even when every
// retained component is pinned and the producer raised no warning, and the wording of the warning
// cannot change the outcome.
func TestUnresolvedRequiredSelectionScoresPartial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		warnings []string
	}{
		{name: "no warning"},
		{name: "reworded warning", warnings: []string{"pnpm dependency second-kit@1.0.0 has no matching snapshot, scope unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := scanWithProducer(t, flagSBOM{flag: true, warnings: tc.warnings}, nil)
			requireOutcome(t, result, "dependency_resolution", scanrun.CoveragePartial, scanrun.ReasonDependencyUnresolved)
			if result.EngineCoverage.Complete() {
				t.Fatalf("coverage %+v must not read complete", result.EngineCoverage)
			}
		})
	}
}

// The same warning text on a healthy document stays complete: only the structured flag scores.
func TestWarningTextAloneKeepsResolutionComplete(t *testing.T) {
	result := scanWithProducer(t, flagSBOM{warnings: []string{"pnpm dependency second-kit@1.0.0 has no matching snapshot, scope unknown"}}, nil)
	requireOutcome(t, result, "dependency_resolution", scanrun.CoverageComplete, scanrun.ReasonNone)
}

// fixedSBOM returns one generated document with the warnings of this scan, modeling a producer whose
// warning wording differs from the one that generated the flag.
type fixedSBOM struct {
	doc      *sbom.SBOM
	warnings []string
}

func (g fixedSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	doc := *g.doc
	doc.TargetRef = ref
	doc.Warnings = append([]string(nil), g.warnings...)
	return &doc, nil
}

// A real owned pnpm generation with a missing sole dev selection keeps its partial verdict when the
// warning is reworded or erased before scoring, while the same warning text on a healthy generation
// stays complete. Both generations have zero packages, so only the structured flag can score partial.
func TestOwnedPnpmFlagScoresWithoutWarningText(t *testing.T) {
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	missing := `lockfileVersion: '9.0'

importers:
  .:
    devDependencies:
      dev-kit: {specifier: ^1.0.0, version: 1.0.0}

packages: {}
snapshots: {}
`
	if err := osWriteFile(dir, "pnpm-lock.yaml", missing); err != nil {
		t.Fatal(err)
	}
	flagged, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(flagged.Components) != 0 || !flagged.UnresolvedRequiredSelection {
		t.Fatalf("components=%d flag=%v, want an empty inventory with the missing required selection flagged", len(flagged.Components), flagged.UnresolvedRequiredSelection)
	}
	healthyLock := `lockfileVersion: '9.0'

importers:
  .: {}

packages: {}
snapshots: {}
`
	if err := osWriteFile(dir, "pnpm-lock.yaml", healthyLock); err != nil {
		t.Fatal(err)
	}
	healthy, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if healthy.UnresolvedRequiredSelection {
		t.Fatal("a healthy generation must not carry the flag")
	}
	for _, tc := range []struct {
		name     string
		warnings []string
	}{
		{name: "reworded", warnings: []string{"rewritten warning text"}},
		{name: "erased"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			partial := scanWithProducer(t, fixedSBOM{doc: flagged, warnings: tc.warnings}, nil)
			if partial.Completeness.ComponentsTotal != 0 {
				t.Fatalf("completeness = %+v, want an empty inventory", partial.Completeness)
			}
			requireOutcome(t, partial, "dependency_resolution", scanrun.CoveragePartial, scanrun.ReasonDependencyUnresolved)
		})
	}
	complete := scanWithProducer(t, fixedSBOM{doc: healthy, warnings: []string{"pnpm dependency dev-kit@1.0.0 has no matching snapshot, scope unknown"}}, nil)
	requireOutcome(t, complete, "dependency_resolution", scanrun.CoverageComplete, scanrun.ReasonNone)
}

// A flagged document with zero components (a missing sole dev selection) still scores partial.
func TestUnresolvedRequiredSelectionWithEmptyInventory(t *testing.T) {
	result := scanWithProducer(t, flagSBOM{flag: true}, nil)
	resolved := result.Completeness.ComponentsResolved
	if result.Completeness.ComponentsTotal != 0 || resolved != 0 {
		t.Fatalf("completeness = %+v, want an empty inventory", result.Completeness)
	}
	requireOutcome(t, result, "dependency_resolution", scanrun.CoveragePartial, scanrun.ReasonDependencyUnresolved)
}

// A flagged document must not be stored in the SBOM cache, even when it raises no warning at all:
// a cached copy would be served as complete once the lock is fixed.
func TestFlaggedDocumentIsNeverCached(t *testing.T) {
	cache := newRecordingCache()
	gen := &identifiedGenerator{identity: "test/1", source: "ownsbom"}
	genHook := &flaggingGenerator{inner: gen}
	if _, _, err := identityService(genHook, cache).loadOrGenerateSBOM(context.Background(), "/ws"); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(cache.storeKey) != 0 {
		t.Fatalf("a document with an unresolved required selection was cached under %q", cache.storeKey)
	}
}

// flaggingGenerator marks every generated document, the way a real pnpm generation with a missing
// required snapshot would.
type flaggingGenerator struct{ inner ports.SBOMGenerator }

func (g *flaggingGenerator) Generate(ctx context.Context, ref string) (*sbom.SBOM, error) {
	doc, err := g.inner.Generate(ctx, ref)
	if err == nil && doc != nil {
		doc.UnresolvedRequiredSelection = true
	}
	return doc, err
}

func (g *flaggingGenerator) SBOMProducerIdentity(ctx context.Context, dir string) (string, bool, error) {
	if p, ok := g.inner.(ports.SBOMProducerIdentity); ok {
		return p.SBOMProducerIdentity(ctx, dir)
	}
	return "", false, nil
}

// The attempted engine outcome on a later source failure keeps the partial resolution verdict, so a
// failed scan still reports why its dependency coverage was already incomplete.
func TestAttemptedOutcomeKeepsPartialResolutionOnSourceFailure(t *testing.T) {
	jobs := newFakeJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.sbomGen = flagSBOM{flag: true}
	svc.sources = []ports.DetectionSource{failingVuln{err: context.DeadlineExceeded}}
	job := ports.ScanJob{ID: "job", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	// runScanJob records the failure on the stored job and returns nil, so the verdict is read from the job.
	if err := svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", job.StartedAt, ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job); err != nil {
		t.Fatal(err)
	}
	got, err := jobs.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ports.ScanFailed {
		t.Fatalf("job status %s, want failed after a source error", got.Status)
	}
	result := &ScanResult{EngineOutcomes: got.EngineOutcomes}
	outcome, ok := result.engineOutcome("dependency_resolution")
	if !ok {
		t.Fatal("no dependency_resolution outcome recorded on the failed attempt")
	}
	if outcome.Execution != scanrun.EngineCompleted || outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonDependencyUnresolved {
		t.Fatalf("dependency_resolution on the failed attempt = %+v, want completed/partial/dependency_unresolved", outcome)
	}
}

// The owned producer flags a pnpm lock whose own project declares an external package its snapshots
// do not hold, and a clean next generation using the same registry is complete again.
func TestOwnedPnpmGenerationFlagsMissingRequiredSelection(t *testing.T) {
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lock := `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}
  second-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`
	if err := osWriteFile(dir, "pnpm-lock.yaml", lock); err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.UnresolvedRequiredSelection {
		t.Fatal("a lock whose project declares second-kit without its snapshot must flag the document")
	}
	if len(doc.Warnings) == 0 {
		t.Fatal("the missing snapshot must still be named in a warning")
	}
	// A clean next generation through the same registry (a long-running server reuses it) is complete:
	// the operator fixed the lock between the two scans.
	if err := osWriteFile(dir, "pnpm-lock.yaml", lock+`  second-kit@1.0.0: {}
`); err != nil {
		t.Fatal(err)
	}
	doc2, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if doc2.UnresolvedRequiredSelection {
		t.Fatal("a per-generation flag must not leak into the next Generate call")
	}
}

// A required external selection without a snapshot flags the document for any importer and at any depth. A
// local workspace link and a miss behind an optional declaration stay complete, as do an empty importer and
// a legacy lock with no importer declarations at all.
func TestOwnedPnpmRequiredTriggerBounds(t *testing.T) {
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		lock string
		want bool
	}{
		{
			name: "another importer owns the miss",
			want: true,
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
  apps/docs:
    dependencies:
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`,
		},
		{
			name: "workspace link instead of a snapshot",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
      second-kit: {specifier: workspace:*, version: link:../second-kit}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`,
		},
		{
			name: "transitive-only snapshot miss",
			want: true,
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0:
    dependencies:
      second-kit: 1.0.0
`,
		},
		{
			name: "only an optional declaration misses",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`,
		},
		{
			name: "misses behind optional declarations",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      third-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}
  third-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0:
    optionalDependencies:
      second-kit: 1.0.0
  third-kit@1.0.0:
    dependencies:
      second-kit: 1.0.0
`,
		},
		{
			name: "an optional path and a required path to one miss",
			want: true,
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    optionalDependencies:
      third-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}
  third-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0:
    dependencies:
      third-kit: 1.0.0
  third-kit@1.0.0:
    dependencies:
      second-kit: 1.0.0
`,
		},
		{
			name: "the project importer is empty",
			lock: `lockfileVersion: '9.0'

importers:
  .: {}
  apps/docs:
    dependencies:
      second-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  second-kit@1.0.0: {}

snapshots:
  second-kit@1.0.0: {}
`,
		},
		{
			name: "legacy lock with no importer declarations",
			lock: `lockfileVersion: '5.4'

packages:
  /first-kit/1.0.0:
    resolution: {integrity: sha512-aaa}

snapshots:
  /first-kit/1.0.0:
    resolution: {integrity: sha512-aaa}
`,
		},
		{
			name: "a valid mixed production, development and optional graph",
			lock: `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: ^1.0.0, version: 1.0.0}
    devDependencies:
      second-kit: {specifier: ^1.0.0, version: 2.0.0}
    optionalDependencies:
      third-kit: {specifier: ^1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}
  second-kit@2.0.0: {}
  third-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
  second-kit@2.0.0: {}
  third-kit@1.0.0: {}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := osWriteFile(dir, "pnpm-lock.yaml", tc.lock); err != nil {
				t.Fatal(err)
			}
			doc, err := registry.Generate(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if doc.UnresolvedRequiredSelection != tc.want {
				t.Fatalf("UnresolvedRequiredSelection = %v, want %v", doc.UnresolvedRequiredSelection, tc.want)
			}
		})
	}
}

// A required root selection whose exact peer context no snapshot holds also flags: the peer snapshot
// that exists is a different selection and cannot satisfy this one.
func TestOwnedPnpmExactPeerMismatchFlags(t *testing.T) {
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lock := `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      plugin: {specifier: ^1.0.0, version: 1.0.0(peer@1.0.0)}

packages:
  plugin@1.0.0: {}
  peer@1.0.0: {}

snapshots:
  plugin@1.0.0(peer@2.0.0):
    dependencies: {peer: 2.0.0}
  peer@2.0.0: {}
`
	if err := osWriteFile(dir, "pnpm-lock.yaml", lock); err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.UnresolvedRequiredSelection {
		t.Fatal("the exact peer context plugin@1.0.0(peer@1.0.0) has no snapshot; the document must flag")
	}
}
