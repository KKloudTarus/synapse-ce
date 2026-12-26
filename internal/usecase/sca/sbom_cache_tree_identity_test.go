package sca

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// writeTeamModule writes a one-file Go module whose go.mod requires golang.org/x/crypto at version and pins
// its modification time, so two such trees share every byte of SBOM cache metadata.
func writeTeamModule(t *testing.T, dir, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "go.mod")
	body := "module example.com/team\n\ngo 1.22\n\nrequire golang.org/x/crypto " + version + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

func cryptoVersion(doc *sbom.SBOM) string {
	for _, c := range doc.Components {
		if c.Name == "golang.org/x/crypto" {
			return c.Version
		}
	}
	return ""
}

// TestSBOMCacheNeverServesAnotherTreesPackages runs the owned producer and the real filesystem cache over two
// trees whose go.mod files share path, size and modification time but require different versions. Each scan,
// in either order, must report its own version; rescanning an unchanged tree must still be a cache hit.
func TestSBOMCacheNeverServesAnotherTreesPackages(t *testing.T) {
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, order := range [][2]string{{"v0.36.0", "v0.52.0"}, {"v0.52.0", "v0.36.0"}} {
		t.Run(order[0]+"_then_"+order[1], func(t *testing.T) {
			work := t.TempDir()
			svc := identityService(registry, sbomcache.New(filepath.Join(work, "cache")))
			first, second := filepath.Join(work, "first"), filepath.Join(work, "second")
			writeTeamModule(t, first, order[0])
			writeTeamModule(t, second, order[1])

			doc, hit, err := svc.loadOrGenerateSBOM(ctx, first)
			if err != nil || hit || cryptoVersion(doc) != order[0] {
				t.Fatalf("first scan: hit=%v version=%q err=%v, want a miss reporting %s", hit, cryptoVersion(doc), err, order[0])
			}
			doc, hit, err = svc.loadOrGenerateSBOM(ctx, second)
			if err != nil || hit || cryptoVersion(doc) != order[1] {
				t.Fatalf("second tree: hit=%v version=%q err=%v, want a miss reporting %s", hit, cryptoVersion(doc), err, order[1])
			}
			doc, hit, err = svc.loadOrGenerateSBOM(ctx, first)
			if err != nil || !hit || cryptoVersion(doc) != order[0] {
				t.Fatalf("unchanged first tree: hit=%v version=%q err=%v, want a hit reporting %s", hit, cryptoVersion(doc), err, order[0])
			}

			// The same-path edit the metadata digest cannot see: the manifest is replaced by one of the same size
			// and given back its modification time. The old inventory must not come back. The tree now holds the
			// second tree's exact bytes, so the second tree's entry is a correct answer.
			writeTeamModule(t, first, order[1])
			doc, _, err = svc.loadOrGenerateSBOM(ctx, first)
			if err != nil || cryptoVersion(doc) != order[1] {
				t.Fatalf("manifest replaced in place: version=%q err=%v, want %s", cryptoVersion(doc), err, order[1])
			}
		})
	}
}
