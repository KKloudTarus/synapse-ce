package sbom

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
)

// assertIndexMatchesLegacy compares every graph member and one absent name through a single index and
// through the legacy functions.
func assertIndexMatchesLegacy(t *testing.T, name string, deps []Dependency, componentIDs map[string]bool) {
	t.Helper()
	idx := NewDependencyIndex(deps)
	targets := map[string]bool{"absent@0": true}
	for _, d := range deps {
		targets[d.Ref] = true
		for _, on := range d.DependsOn {
			targets[on] = true
		}
	}
	ordered := make([]string, 0, len(targets))
	for target := range targets {
		ordered = append(ordered, target)
	}
	slices.Sort(ordered)
	for _, target := range ordered {
		if got, want := idx.PathToRoot(target), legacyPathToRoot(deps, target); !slices.Equal(got, want) || (got == nil) != (want == nil) {
			t.Errorf("%s: PathToRoot(%q) = %#v, want %#v", name, target, got, want)
		}
		if got, want := idx.IsDirect(componentIDs, target), legacyIsDirect(deps, componentIDs, target); got != want {
			t.Errorf("%s: IsDirect(%q) = %v, want %v", name, target, got, want)
		}
		if got, want := idx.IntroducedBy(target), legacyIntroducedBy(deps, target); !slices.Equal(got, want) || (got == nil) != (want == nil) {
			t.Errorf("%s: IntroducedBy(%q) = %#v, want %#v", name, target, got, want)
		}
	}
}

func TestDependencyIndexMatchesLegacyOnShapes(t *testing.T) {
	cases := []struct {
		name string
		deps []Dependency
		ids  map[string]bool
	}{
		{name: "empty graph"},
		{name: "single edge", deps: []Dependency{{Ref: "a", DependsOn: []string{"b"}}}},
		{
			name: "multiple roots",
			deps: []Dependency{
				{Ref: "r1", DependsOn: []string{"m"}},
				{Ref: "r2", DependsOn: []string{"m"}},
				{Ref: "r3", DependsOn: []string{"x"}},
				{Ref: "m", DependsOn: []string{"leaf"}},
				{Ref: "x", DependsOn: []string{"leaf"}},
			},
		},
		{
			// Two paths of equal length: the first dependent in edge order wins.
			name: "equal-length routes",
			deps: []Dependency{
				{Ref: "root", DependsOn: []string{"left", "right"}},
				{Ref: "right", DependsOn: []string{"leaf"}},
				{Ref: "left", DependsOn: []string{"leaf"}},
			},
		},
		{
			name: "duplicate edges",
			deps: []Dependency{
				{Ref: "root", DependsOn: []string{"a", "a"}},
				{Ref: "root", DependsOn: []string{"a"}},
				{Ref: "a", DependsOn: []string{"b", "b"}},
			},
		},
		{
			name: "cycle only",
			deps: []Dependency{
				{Ref: "a", DependsOn: []string{"b"}},
				{Ref: "b", DependsOn: []string{"a"}},
			},
		},
		{
			name: "cycle under a root",
			deps: []Dependency{
				{Ref: "root", DependsOn: []string{"a"}},
				{Ref: "a", DependsOn: []string{"b"}},
				{Ref: "b", DependsOn: []string{"a", "c"}},
			},
		},
		{
			name: "self links",
			deps: []Dependency{
				{Ref: "s", DependsOn: []string{"s"}},
				{Ref: "root", DependsOn: []string{"t"}},
				{Ref: "t", DependsOn: []string{"t", "u"}},
			},
		},
		{
			name: "disconnected components and a bare ref",
			deps: []Dependency{
				{Ref: "a", DependsOn: []string{"b"}},
				{Ref: "c", DependsOn: []string{"d"}},
				{Ref: "lonely"},
			},
		},
		{
			name: "explicit project declarations",
			deps: []Dependency{
				{Ref: "project", ProjectRoot: true, DependsOn: []string{"lib", "shared"}},
				{Ref: "lib", DependsOn: []string{"shared"}},
				{Ref: "", ProjectRoot: true, DependsOn: []string{"anon"}},
				{Ref: "other", DependsOn: []string{"anon"}},
			},
			ids: map[string]bool{"lib": true, "shared": true, "other": true, "anon": true},
		},
		{
			name: "empty identities",
			deps: []Dependency{
				{Ref: "", DependsOn: []string{"x", ""}},
				{Ref: "x", DependsOn: []string{""}},
			},
			ids: map[string]bool{"x": true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertIndexMatchesLegacy(t, tc.name, tc.deps, tc.ids)
		})
	}
}

// randomGraph builds a graph with layered roots, back edges, duplicate edges and self-links. Half of the
// refs are components, and a few edges come from project roots.
func randomGraph(seed int64, nodes, edges int) ([]Dependency, map[string]bool) {
	rng := rand.New(rand.NewSource(seed))
	name := func(i int) string { return fmt.Sprintf("pkg-%03d@1.%d.0", i, i%7) }
	byRef := map[string]*Dependency{}
	var order []string
	add := func(from, to string, project bool) {
		key := fmt.Sprintf("%s|%v", from, project)
		d, ok := byRef[key]
		if !ok {
			d = &Dependency{Ref: from, ProjectRoot: project}
			byRef[key] = d
			order = append(order, key)
		}
		d.DependsOn = append(d.DependsOn, to)
	}
	for e := 0; e < edges; e++ {
		from := rng.Intn(nodes)
		var to int
		switch r := rng.Intn(20); {
		case r == 0:
			to = from // self-link
		case r < 3:
			to = rng.Intn(nodes) // any direction, so cycles appear
		default:
			if from == nodes-1 {
				continue
			}
			to = from + 1 + rng.Intn(nodes-from-1) // mostly downward edges
		}
		add(name(from), name(to), rng.Intn(40) == 0)
		if rng.Intn(25) == 0 {
			add(name(from), name(to), false) // duplicate edge
		}
	}
	deps := make([]Dependency, 0, len(order))
	for _, key := range order {
		deps = append(deps, *byRef[key])
	}
	ids := map[string]bool{}
	for i := 0; i < nodes; i++ {
		if rng.Intn(2) == 0 {
			ids[name(i)] = true
		}
	}
	return deps, ids
}

func TestDependencyIndexMatchesLegacyOnRandomGraphs(t *testing.T) {
	for seed := int64(1); seed <= 40; seed++ {
		nodes := 5 + int(seed)*3
		deps, ids := randomGraph(seed, nodes, nodes*2)
		assertIndexMatchesLegacy(t, fmt.Sprintf("seed %d", seed), deps, ids)
	}
}

// Two indexes queried alternately must not leak walk state into each other, and returning to the first
// must give its own answers again.
func TestDependencyIndexesStayIsolated(t *testing.T) {
	depsA := []Dependency{{Ref: "ra", DependsOn: []string{"shared"}}, {Ref: "shared", DependsOn: []string{"leaf"}}}
	depsB := []Dependency{{Ref: "rb", DependsOn: []string{"leaf"}}, {Ref: "leaf", DependsOn: []string{"leaf"}}}
	a, b := NewDependencyIndex(depsA), NewDependencyIndex(depsB)
	for round := 0; round < 3; round++ {
		if got := a.PathToRoot("leaf"); !slices.Equal(got, []string{"ra", "shared", "leaf"}) {
			t.Fatalf("round %d: index A path = %v", round, got)
		}
		if got := b.PathToRoot("leaf"); !slices.Equal(got, []string{"rb", "leaf"}) {
			t.Fatalf("round %d: index B path = %v", round, got)
		}
		if got := a.IntroducedBy("leaf"); !slices.Equal(got, []string{"ra"}) {
			t.Fatalf("round %d: index A introducers = %v", round, got)
		}
		if got := b.IntroducedBy("shared"); got != nil {
			t.Fatalf("round %d: index B knows a node only A has: %v", round, got)
		}
	}
}

// The visited marks are reused across walks; when the walk counter wraps they must be cleared.
func TestDependencyIndexEpochWrap(t *testing.T) {
	deps := []Dependency{
		{Ref: "root", DependsOn: []string{"a"}},
		{Ref: "a", DependsOn: []string{"b"}},
		{Ref: "b", DependsOn: []string{"a"}},
	}
	idx := NewDependencyIndex(deps)
	// The first walk stamps its nodes with epoch 1, the value the counter restarts at after the wrap; a stamp
	// left over from it would read as visited and cut the walk short.
	if got := idx.PathToRoot("b"); !slices.Equal(got, []string{"root", "a", "b"}) {
		t.Fatalf("first walk: path = %v", got)
	}
	idx.epoch = ^uint32(0) // the next walk wraps the counter
	for i := 0; i < 4; i++ {
		if got := idx.PathToRoot("b"); !slices.Equal(got, []string{"root", "a", "b"}) {
			t.Fatalf("walk %d near the wrap: path = %v", i, got)
		}
	}
}

// benchmarkGraph is a layered graph sized like the frozen inventory in the issue: about 1,900 components
// and 3,900 edges.
func benchmarkGraph() ([]Dependency, []string, map[string]bool) {
	deps, ids := randomGraph(7, 1900, 3900)
	seen := map[string]bool{}
	var targets []string
	for _, d := range deps {
		for _, x := range append([]string{d.Ref}, d.DependsOn...) {
			if !seen[x] {
				seen[x] = true
				targets = append(targets, x)
			}
		}
	}
	return deps, targets, ids
}

// BenchmarkDependencyExplanations requests the path, direct flag and introducers for every component of
// one inventory, the workload of attachDependencyPaths. Index construction is inside the timed loop.
func BenchmarkDependencyExplanations(b *testing.B) {
	deps, targets, ids := benchmarkGraph()
	b.Run("legacy/all", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, target := range targets {
				_ = legacyPathToRoot(deps, target)
				_ = legacyIsDirect(deps, ids, target)
				_ = legacyIntroducedBy(deps, target)
			}
		}
	})
	b.Run("index/all", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			idx := NewDependencyIndex(deps)
			for _, target := range targets {
				_ = idx.PathToRoot(target)
				_ = idx.IsDirect(ids, target)
				_ = idx.IntroducedBy(target)
			}
		}
	})
	one := targets[len(targets)-1]
	b.Run("legacy/one", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = legacyPathToRoot(deps, one)
			_ = legacyIsDirect(deps, ids, one)
			_ = legacyIntroducedBy(deps, one)
		}
	})
	b.Run("index/one", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			idx := NewDependencyIndex(deps)
			_ = idx.PathToRoot(one)
			_ = idx.IsDirect(ids, one)
			_ = idx.IntroducedBy(one)
		}
	})
}
