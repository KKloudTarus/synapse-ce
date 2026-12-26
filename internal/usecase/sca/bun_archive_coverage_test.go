package sca

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// archiveCountSBOM is a producer whose document carries this generation's
// archive-omission count, the way the owned Bun parser reports a workspace that
// requires a remote archive the inventory cannot represent.
type archiveCountSBOM struct {
	count     int
	warnings  []string
	identity  string
	cacheable bool
}

func (g archiveCountSBOM) SBOMProducerIdentity(context.Context, string) (string, bool, error) {
	return g.identity, g.cacheable, nil
}

func (g archiveCountSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	return &sbom.SBOM{TargetRef: ref, BunArchiveOmissions: g.count, Warnings: append([]string(nil), g.warnings...)}, nil
}

// recordingArchiveCache records whether Store ran.
type recordingArchiveCache struct {
	stored int
}

func (c *recordingArchiveCache) Load(context.Context, string, string) (*sbom.SBOM, bool, error) {
	return nil, false, nil
}
func (c *recordingArchiveCache) Store(context.Context, string, string, *sbom.SBOM) error {
	c.stored++
	return nil
}

// bunArchiveWarning is the fixed disclosure line the producer emits.
const bunArchiveWarning = "bun.lock workspaces omitted required remote archive declarations (count 1)"

// The omission count alone must make dependency_resolution partial with
// dependency_unresolved: a clean-looking component list and no warnings is
// exactly the shape that used to read as complete.
func TestBunArchiveOmissionMarksDependencyResolutionPartial(t *testing.T) {
	result := scanWithProducer(t, archiveCountSBOM{count: 1, warnings: []string{bunArchiveWarning}, identity: "test/1"}, nil)
	if result.Completeness.Confident {
		t.Errorf("completeness = %+v: an omitted required archive cannot read as confident", result.Completeness)
	}
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Execution != scanrun.EngineCompleted || dep.Coverage != scanrun.CoveragePartial || dep.Reason != scanrun.ReasonDependencyUnresolved {
		t.Fatalf("dependency_resolution outcome %+v, want completed partial (dependency_unresolved)", dep)
	}
	if !slices.Contains(result.SourceWarnings, bunArchiveWarning) {
		t.Errorf("source warnings = %q, want the archive line", result.SourceWarnings)
	}
}

// Zero components plus an omission count is still partial: the guard that keeps
// an empty-but-complete project quiet must not swallow the count.
func TestBunArchiveOmissionPartialWithoutComponents(t *testing.T) {
	result := scanWithProducer(t, archiveCountSBOM{count: 2, identity: "test/1"}, nil)
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Coverage != scanrun.CoveragePartial || dep.Reason != scanrun.ReasonDependencyUnresolved {
		t.Fatalf("dependency_resolution outcome %+v, want partial (dependency_unresolved) with zero components", dep)
	}
}

// Removing the count and keeping the warning is not enough: the outcome follows
// the count, never parsed warning text.
func TestBunArchiveOutcomeFollowsTheCountNotTheWarning(t *testing.T) {
	result := scanWithProducer(t, archiveCountSBOM{warnings: []string{bunArchiveWarning}, identity: "test/1"}, nil)
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Coverage != scanrun.CoverageComplete {
		t.Fatalf("dependency_resolution outcome %+v: a warning without a count must not make it partial", dep)
	}
}

// A healthy document with an injected identical warning text must also stay
// complete: the decision is structural.
func TestBunArchiveInjectedWarningDoesNotMakePartial(t *testing.T) {
	result := scanWithProducer(t, warningSBOM{warnings: []string{bunArchiveWarning}}, nil)
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Coverage != scanrun.CoverageComplete {
		t.Fatalf("dependency_resolution outcome %+v: injected text must not make it partial", dep)
	}
}

// An inventory with omissions must never be written to the SBOM cache, even
// when its warnings were cleared, so a later scan cannot inherit it.
func TestBunArchiveOmissionIsNeverCached(t *testing.T) {
	cache := &recordingArchiveCache{}
	gen := archiveCountSBOM{count: 1, identity: "test/1", cacheable: true}
	svc := &Service{sbomGen: gen, sbomCache: cache, prov: ports.Provenance{ToolVersions: map[string]string{"go-enry": "enry/2.9.0", "synapse": "synapse/1.2.3"}}}
	if _, _, err := svc.loadOrGenerateSBOM(context.Background(), "/ws"); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if cache.stored != 0 {
		t.Fatalf("a document with archive omissions was cached %d time(s)", cache.stored)
	}
	// A clean document from the same producer is still cacheable.
	clean := archiveCountSBOM{identity: "test/1", cacheable: true}
	svc2 := &Service{sbomGen: clean, sbomCache: cache, prov: ports.Provenance{ToolVersions: map[string]string{"go-enry": "enry/2.9.0", "synapse": "synapse/1.2.3"}}}
	if _, _, err := svc2.loadOrGenerateSBOM(context.Background(), "/ws"); err != nil {
		t.Fatalf("generate clean: %v", err)
	}
	if cache.stored != 1 {
		t.Fatalf("a clean document was stored %d time(s), want 1", cache.stored)
	}
}

// A partial dependency resolution recorded for omitted archives must survive a
// later source failure: the attempt's engine facts stay readable.
func TestBunArchivePartialSurvivesSourceFailure(t *testing.T) {
	jobs := newFakeJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.sbomGen = archiveCountSBOM{count: 1, identity: "test/1"}
	svc.sources = []ports.DetectionSource{failingVuln{err: context.DeadlineExceeded}}
	svc.strictSources = true
	job := ports.ScanJob{ID: "job-archive", EngagementID: "e1", Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if err := svc.runScanJob(shared.WithTenant(context.Background(), shared.DefaultTenant), "operator", "e1", job.StartedAt, ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"}, ScanOptions{Mode: ScanModeFull}, job); err != nil {
		t.Fatal(err)
	}
	got, err := jobs.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	result := &ScanResult{EngineOutcomes: got.EngineOutcomes}
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Execution != scanrun.EngineCompleted || dep.Coverage != scanrun.CoveragePartial {
		t.Fatalf("dependency_resolution outcome %+v, want completed partial that survives the source failure", dep)
	}
}

// scaBunArchiveLocator is the real fixture's synthetic archive locator. Every
// userinfo, host, port, filename, query and fragment piece is a canary that must
// stay out of the service's logs.
const scaBunArchiveLocator = "https://sca-canary-user:sca-canary-secret@sca-canary-host.example:9443/pkg/sca-canary-part1.tgz?sca-canary-query#sca-canary-frag"

// scaBunArchiveLock mirrors the reduced Bun workspace lock: a pinned registry
// sibling chain plus one member that requires the HTTPS archive.
const scaBunArchiveLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "xlsx": "` + scaBunArchiveLocator + `",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],
    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],
    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],
    "packages/app/xlsx": ["` + scaBunArchiveLocator + `", "", {}, "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="],
  }
}
`

// A full scan over the real owned Bun fixture must not log locator text. The
// logger captures everything the service logs; the fixture's synthetic canary
// must not appear, and dependency resolution is still partial with the fixed
// count line as its source warning.
func TestBunArchiveScanLogsNoLocatorText(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"package.json": `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4"}}`,
		"bun.lock":     scaBunArchiveLock,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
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
	dep, ok := result.engineOutcome("dependency_resolution")
	if !ok || dep.Coverage != scanrun.CoveragePartial || dep.Reason != scanrun.ReasonDependencyUnresolved {
		t.Fatalf("dependency_resolution outcome %+v, want partial (dependency_unresolved) on the real fixture", dep)
	}
	if !slices.Contains(result.SourceWarnings, bunArchiveWarning) {
		t.Errorf("source warnings lack the fixed archive count line")
	}
	canaries := []string{
		"sca-canary-user", "sca-canary-secret", "sca-canary-host.example", "sca-canary-host.example:9443",
		"sca-canary-part1.tgz", "sca-canary-query", "sca-canary-frag", scaBunArchiveLocator,
	}
	for i, canary := range canaries {
		if strings.Contains(logs.String(), canary) {
			t.Errorf("the scan log leaked archive canary #%d", i)
		}
	}
}
