package sbom

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"testing"
)

// The frozen OpenCode graph is the dependency graph the owned producer at 8182c72e emitted for OpenCode's
// root bun.lock at c9ae89a3 (MIT). testdata/frozen-opencode-graph.json.gz records the source commit, the
// lockfile digest and the producer revision next to the 1,903 components and 3,893 directed pairs, so the
// identity check and the paired passes run on the exact graph the original measurement used.
const (
	frozenOpenCodeGraphPath   = "testdata/frozen-opencode-graph.json.gz"
	frozenOpenCodeGraphSHA256 = "1019f511a3f47c965643ce3e06215987f7bc14273de50145551e8a541c312504"
	frozenOpenCodeComponents  = 1903
	frozenOpenCodePairs       = 3893
)

type frozenGraphFile struct {
	Schema string `json:"schema"`
	Source struct {
		Repository       string `json:"repository"`
		Commit           string `json:"commit"`
		LockfileSHA256   string `json:"lockfile_sha256"`
		ProducerRevision string `json:"producer_revision"`
	} `json:"source"`
	Components []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"depends_on"`
	} `json:"dependencies"`
}

// loadFrozenOpenCodeGraph reads the fixture and refuses it unless its digest, component count and pair count
// are the frozen graph's.
func loadFrozenOpenCodeGraph(tb testing.TB) ([]Component, []Dependency) {
	tb.Helper()
	raw, err := os.ReadFile(frozenOpenCodeGraphPath)
	if err != nil {
		tb.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != frozenOpenCodeGraphSHA256 {
		tb.Fatalf("frozen graph digest = %s, want %s", got, frozenOpenCodeGraphSHA256)
	}
	f, err := os.Open(frozenOpenCodeGraphPath)
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		tb.Fatal(err)
	}
	body, err := io.ReadAll(zr)
	if err != nil {
		tb.Fatal(err)
	}
	var file frozenGraphFile
	if err := json.Unmarshal(body, &file); err != nil {
		tb.Fatal(err)
	}
	if file.Schema != "synapse-frozen-graph-v1" || file.Source.Commit != "c9ae89a38b3330456c1349c40b757248eba00c43" {
		tb.Fatalf("unexpected frozen graph header: schema %q commit %q", file.Schema, file.Source.Commit)
	}
	components := make([]Component, 0, len(file.Components))
	for _, c := range file.Components {
		components = append(components, Component{Name: c.Name, Version: c.Version, PURL: c.PURL})
	}
	deps := make([]Dependency, 0, len(file.Dependencies))
	pairs := map[[2]string]bool{}
	for _, d := range file.Dependencies {
		deps = append(deps, Dependency{Ref: d.Ref, DependsOn: d.DependsOn})
		for _, on := range d.DependsOn {
			pairs[[2]string{d.Ref, on}] = true
		}
	}
	if len(components) != frozenOpenCodeComponents || len(pairs) != frozenOpenCodePairs {
		tb.Fatalf("frozen graph has %d components and %d pairs, want %d and %d", len(components), len(pairs), frozenOpenCodeComponents, frozenOpenCodePairs)
	}
	return components, deps
}

// frozenOpenCodeTargets is the request the original harness made: one explanation per component, by name and
// version, in inventory order.
func frozenOpenCodeTargets(components []Component) []string {
	targets := make([]string, 0, len(components))
	for _, c := range components {
		targets = append(targets, ComponentID(c.Name, c.Version, c.PURL))
	}
	return targets
}

// Every explanation the index gives on the frozen graph must equal the previous implementation's: the
// package-level path, direct flag and introducer list for each of the 1,903 components, and the node-level
// PathToRoot, IsDirect and IntroducedBy. A nil path and an empty one are kept apart.
func TestFrozenOpenCodeGraphMatchesLegacy(t *testing.T) {
	components, deps := loadFrozenOpenCodeGraph(t)
	g := NewPackageGraph(components)
	idx := NewDependencyIndex(deps)
	nonempty, absent := 0, 0
	for _, id := range frozenOpenCodeTargets(components) {
		wantPath, wantDirect, wantIntroducers := legacyReach(g, deps, id)
		path, direct, introducers := g.ReachIndexed(idx, id)
		if (path == nil) != (wantPath == nil) || !slices.Equal(path, wantPath) {
			t.Fatalf("%s: path %q, previous implementation %q", id, path, wantPath)
		}
		if direct != wantDirect {
			t.Fatalf("%s: direct %v, previous implementation %v", id, direct, wantDirect)
		}
		if (introducers == nil) != (wantIntroducers == nil) || !slices.Equal(introducers, wantIntroducers) {
			t.Fatalf("%s: introducers %q, previous implementation %q", id, introducers, wantIntroducers)
		}
		if wantPath == nil {
			absent++
		} else {
			nonempty++
		}
	}
	if nonempty != 1555 || absent != 348 {
		t.Fatalf("frozen graph explanations: %d nonempty and %d absent, want 1555 and 348", nonempty, absent)
	}
	for _, c := range components {
		node := c.DependencyID()
		if got, want := idx.PathToRoot(node), legacyPathToRoot(deps, node); (got == nil) != (want == nil) || !slices.Equal(got, want) {
			t.Fatalf("%s: PathToRoot %q, previous implementation %q", node, got, want)
		}
		if got, want := idx.IsDirect(g.members, node), legacyIsDirect(deps, g.members, node); got != want {
			t.Fatalf("%s: IsDirect %v, previous implementation %v", node, got, want)
		}
		if got, want := idx.IntroducedBy(node), legacyIntroducedBy(deps, node); (got == nil) != (want == nil) || !slices.Equal(got, want) {
			t.Fatalf("%s: IntroducedBy %q, previous implementation %q", node, got, want)
		}
	}
}

// BenchmarkFrozenOpenCodeReach is the explanation workload on the frozen graph: the previous implementation
// against the index, for every component, a 16-component subset and one component. Decoding the fixture is
// outside the timer; index construction is inside it. Run one pass per fresh process, for example
// `-test.run=^$ -test.bench='FrozenOpenCodeReach/index/all' -test.benchtime=1x -test.benchmem`.
func BenchmarkFrozenOpenCodeReach(b *testing.B) {
	components, deps := loadFrozenOpenCodeGraph(b)
	g := NewPackageGraph(components)
	targets := frozenOpenCodeTargets(components)
	sets := []struct {
		name    string
		targets []string
	}{
		{"all", targets},
		{"subset16", targets[len(targets)-16:]},
		{"one", targets[len(targets)-1:]},
	}
	for _, set := range sets {
		b.Run("legacy/"+set.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				for _, id := range set.targets {
					_, _, _ = legacyReach(g, deps, id)
				}
			}
		})
		b.Run("index/"+set.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				idx := NewDependencyIndex(deps)
				for _, id := range set.targets {
					_, _, _ = g.ReachIndexed(idx, id)
				}
			}
		})
	}
}
