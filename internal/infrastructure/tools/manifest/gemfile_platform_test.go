package manifest

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// platformBuildsLock mirrors the shape of a multi-platform Bundler lockfile: nokogiri ships a source build that
// needs mini_portile2 and precompiled builds that do not; psych and racc ship a generic and a java build;
// google-protobuf's java build alone needs ffi; sass-embedded has an android build for which google-protobuf
// ships no build, so it falls back to the generic one.
const platformBuildsLock = `GEM
  remote: https://rubygems.org/
  specs:
    bigdecimal (4.0.1)
    bigdecimal (4.0.1-java)
    date (3.5.1)
    date (3.5.1-java)
    ffi (1.17.3)
    ffi (1.17.3-java)
    ffi (1.17.3-x86_64-linux-musl)
    google-protobuf (4.33.4)
      bigdecimal
      rake (>= 13)
    google-protobuf (4.33.4-java)
      bigdecimal
      ffi (~> 1)
    google-protobuf (4.33.4-x86_64-linux-musl)
      bigdecimal
      rake (>= 13)
    jar-dependencies (0.5.5)
    mini_portile2 (2.8.9)
    nokogiri (1.19.5)
      mini_portile2 (~> 2.8.2)
      racc (~> 1.4)
    nokogiri (1.19.5-java)
      racc (~> 1.4)
    nokogiri (1.19.5-x86_64-linux-musl)
      racc (~> 1.4)
    psych (5.3.1)
      date
      stringio
    psych (5.3.1-java)
      date
      jar-dependencies (>= 0.1.7)
    racc (1.8.1)
    racc (1.8.1-java)
    rake (13.3.1)
    sass-embedded (1.97.2)
      google-protobuf (~> 4.31)
      rake (>= 13)
    sass-embedded (1.97.2-aarch64-linux-android)
      google-protobuf (~> 4.31)
    sass-embedded (1.97.2-x86_64-linux-musl)
      google-protobuf (~> 4.31)
    stringio (3.2.0)

PLATFORMS
  aarch64-linux-android
  java
  ruby
  x86_64-linux-musl

DEPENDENCIES
  nokogiri
  psych
  sass-embedded
`

func gem(nameAtVersion string) string { return "pkg:gem/" + nameAtVersion }

func gemLockEdges(data []byte) []sbom.Dependency {
	return parseGemfileLockEdges(data, newGemGraph())
}

func edgeMap(deps []sbom.Dependency) map[string][]string {
	out := make(map[string][]string, len(deps))
	for _, d := range deps {
		out[d.Ref] = d.DependsOn
	}
	return out
}

func TestParseGemfileLockEdgesKeepsEachPlatformBuildsDependencies(t *testing.T) {
	got := edgeMap(gemLockEdges([]byte(platformBuildsLock)))
	want := map[string][]string{
		gem("google-protobuf@4.33.4"):                     {gem("bigdecimal@4.0.1"), gem("rake@13.3.1")},
		gem("google-protobuf@4.33.4-java"):                {gem("bigdecimal@4.0.1-java"), gem("ffi@1.17.3-java")},
		gem("google-protobuf@4.33.4-x86_64-linux-musl"):   {gem("bigdecimal@4.0.1"), gem("rake@13.3.1")},
		gem("nokogiri@1.19.5"):                            {gem("mini_portile2@2.8.9"), gem("racc@1.8.1")},
		gem("nokogiri@1.19.5-java"):                       {gem("racc@1.8.1-java")},
		gem("nokogiri@1.19.5-x86_64-linux-musl"):          {gem("racc@1.8.1")},
		gem("psych@5.3.1"):                                {gem("date@3.5.1"), gem("stringio@3.2.0")},
		gem("psych@5.3.1-java"):                           {gem("date@3.5.1-java"), gem("jar-dependencies@0.5.5")},
		gem("sass-embedded@1.97.2"):                       {gem("google-protobuf@4.33.4"), gem("rake@13.3.1")},
		gem("sass-embedded@1.97.2-aarch64-linux-android"): {gem("google-protobuf@4.33.4")},
		gem("sass-embedded@1.97.2-x86_64-linux-musl"):     {gem("google-protobuf@4.33.4-x86_64-linux-musl")},
	}
	if !reflect.DeepEqual(got, want) {
		for ref, deps := range want {
			if !slices.Equal(got[ref], deps) {
				t.Errorf("%s depends on %v, want %v", ref, got[ref], deps)
			}
		}
		for ref, deps := range got {
			if _, ok := want[ref]; !ok {
				t.Errorf("unexpected node %s -> %v", ref, deps)
			}
		}
	}
	if got := checkGemEdgesAgainstLock(t, platformBuildsLock); got != 18 {
		t.Errorf("declared edges = %d, want 18", got)
	}
}

// declaredGemEdges lists, for every locked build, the locked gems it names, as "<build purl> -> <gem name>".
func declaredGemEdges(lock string) []string {
	type build struct {
		ref  string
		deps []string
	}
	var builds []build
	names := map[string]bool{}
	inGEM, inSpecs := false, false
	for _, line := range strings.Split(lock, "\n") {
		if line != "" && !strings.HasPrefix(line, " ") {
			inGEM, inSpecs = line == "GEM", false
			continue
		}
		trimmed := strings.TrimSpace(line)
		if !inGEM {
			continue
		}
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs {
			continue
		}
		switch countIndent(line) {
		case 4:
			if name, ver, ok := parseGemSpecLine(trimmed); ok {
				names[name] = true
				builds = append(builds, build{ref: gemPURL(name, ver)})
			}
		case 6:
			if len(builds) > 0 {
				builds[len(builds)-1].deps = append(builds[len(builds)-1].deps, depName(trimmed))
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range builds {
		for _, d := range b.deps {
			if key := b.ref + " -> " + d; names[d] && !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	slices.Sort(out)
	return out
}

// checkGemEdgesAgainstLock asserts that the parser exports every declared edge, invents none, and links each
// declared edge to exactly one build of the named gem. It returns the number of declared edges.
func checkGemEdgesAgainstLock(t *testing.T, lock string) int {
	t.Helper()
	declared := declaredGemEdges(lock)
	targets := map[string][]string{}
	for _, d := range gemLockEdges([]byte(lock)) {
		for _, on := range d.DependsOn {
			name, _, _ := strings.Cut(strings.TrimPrefix(on, "pkg:gem/"), "@")
			key := d.Ref + " -> " + name
			targets[key] = append(targets[key], on)
		}
	}
	for _, key := range declared {
		switch n := len(targets[key]); {
		case n == 0:
			t.Errorf("missing edge %s", key)
		case n > 1:
			t.Errorf("edge %s links %d builds %v, want one", key, n, targets[key])
		}
	}
	for key := range targets {
		if !slices.Contains(declared, key) {
			t.Errorf("invented edge %s", key)
		}
	}
	return len(declared)
}

// SYNAPSE_TEST_GEMFILE_LOCK names an external lockfile to check the same way, for example the public RubyGems
// Guides lockfile, which is not vendored here.
func TestParseGemfileLockEdgesMatchesAnExternalLockfile(t *testing.T) {
	path := os.Getenv("SYNAPSE_TEST_GEMFILE_LOCK")
	if path == "" {
		t.Skip("SYNAPSE_TEST_GEMFILE_LOCK not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("declared edges: %d", checkGemEdgesAgainstLock(t, string(data)))
}

func TestResolveGemBuild(t *testing.T) {
	b := func(v string) gemBuild { return gemBuild{version: v, platform: gemPlatform(v)} }
	versions := func(builds []gemBuild) []string {
		var out []string
		for _, x := range builds {
			out = append(out, x.version)
		}
		return out
	}
	cases := []struct {
		name       string
		candidates []gemBuild
		platform   string
		want       []string
	}{
		{"same platform wins over generic", []gemBuild{b("1.0"), b("1.0-java")}, "java", []string{"1.0-java"}},
		{"generic when the platform has no build", []gemBuild{b("1.0"), b("1.0-java")}, "x86_64-linux-musl", []string{"1.0"}},
		{"generic parent takes the generic build", []gemBuild{b("1.0-java"), b("1.0")}, "ruby", []string{"1.0"}},
		{"single build always", []gemBuild{b("1.0-java")}, "ruby", []string{"1.0-java"}},
		{"no match and no generic links every build", []gemBuild{b("1.0-arm64-darwin"), b("1.0-java")}, "x86_64-linux-musl", []string{"1.0-arm64-darwin", "1.0-java"}},
		{"unlocked dependency", nil, "ruby", nil},
		{"every build is returned in version order", []gemBuild{b("1.0-java"), b("1.0-arm64-darwin")}, "x86_64-linux-musl", []string{"1.0-arm64-darwin", "1.0-java"}},
		{"more builds than the bound link to the first in version order", manyGemBuilds(maxAmbiguousGemBuilds + 1), "zz-platform", []string{"1.0-p000"}},
		{"exactly the bound still links every build", manyGemBuilds(maxAmbiguousGemBuilds), "zz-platform", versions(manyGemBuilds(maxAmbiguousGemBuilds))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := versions(resolveGemBuild(c.candidates, c.platform)); !slices.Equal(got, c.want) {
				t.Errorf("resolveGemBuild = %v, want %v", got, c.want)
			}
		})
	}
}

func TestGemPlatform(t *testing.T) {
	for version, want := range map[string]string{
		"1.19.5":                   "ruby",
		"1.19.5-x86_64-linux-musl": "x86_64-linux-musl",
		"6.0.1.1-java":             "java",
		"2.0.0.pre.1":              "ruby",
		"1.0-":                     "ruby",
	} {
		if got := gemPlatform(version); got != want {
			t.Errorf("gemPlatform(%q) = %q, want %q", version, got, want)
		}
	}
}

// specBlocks splits the GEM specs of a lockfile into one block per build (the spec line and its dependency
// lines), and returns the text before and after them.
func specBlocks(lock string) (head string, blocks []string, tail string) {
	lines := strings.SplitAfter(lock, "\n")
	start, end := -1, len(lines)
	for i, line := range lines {
		if strings.TrimSpace(line) == "specs:" && start < 0 {
			start = i + 1
			continue
		}
		if start >= 0 && i >= start && countIndent(line) < 4 {
			end = i
			break
		}
	}
	head = strings.Join(lines[:start], "")
	tail = strings.Join(lines[end:], "")
	for _, line := range lines[start:end] {
		if countIndent(line) == 4 {
			blocks = append(blocks, line)
		} else {
			blocks[len(blocks)-1] += line
		}
	}
	return head, blocks, tail
}

func TestParseGemfileLockEdgesIgnoresEntryOrder(t *testing.T) {
	want := gemLockEdges([]byte(platformBuildsLock))
	head, blocks, tail := specBlocks(platformBuildsLock)
	reversed := slices.Clone(blocks)
	slices.Reverse(reversed)
	rotated := append(slices.Clone(blocks[7:]), blocks[:7]...)
	// Swap each pair of neighbours, which moves every platform build relative to its generic build.
	swapped := slices.Clone(blocks)
	for i := 0; i+1 < len(swapped); i += 2 {
		swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
	}
	for name, order := range map[string][]string{"reversed": reversed, "rotated": rotated, "swapped": swapped} {
		lock := head + strings.Join(order, "") + tail
		if got := gemLockEdges([]byte(lock)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s order changed the edges:\n got %v\nwant %v", name, got, want)
		}
	}
}

func TestParseGemfileLockEdgesMergesDuplicateEntries(t *testing.T) {
	lock := "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0)\n      b\n    b (2.0)\n\nGEM\n  remote: https://gems.example/\n  specs:\n    a (1.0)\n      c\n    c (3.0)\n"
	got := edgeMap(gemLockEdges([]byte(lock)))
	if want := []string{gem("b@2.0"), gem("c@3.0")}; !slices.Equal(got[gem("a@1.0")], want) {
		t.Errorf("a depends on %v, want %v", got[gem("a@1.0")], want)
	}
}

// legacyGemEdges is the parser as it was before platform builds were kept apart (one version per gem name),
// kept to show that a lockfile without platform builds produces the same edges as before.
func legacyGemEdges(lock string) map[string][]string {
	versions := map[string]string{}
	type spec struct {
		name string
		deps []string
	}
	var specs []*spec
	inSpecs := false
	for _, line := range strings.Split(lock, "\n") {
		trimmed := strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, " ") {
			inSpecs = line == "GEM"
			continue
		}
		if !inSpecs || trimmed == "specs:" {
			continue
		}
		switch countIndent(line) {
		case 4:
			if name, ver, ok := parseGemSpecLine(trimmed); ok {
				versions[name] = ver
				specs = append(specs, &spec{name: name})
			}
		case 6:
			if len(specs) > 0 {
				if dep := depName(trimmed); dep != "" {
					specs[len(specs)-1].deps = append(specs[len(specs)-1].deps, dep)
				}
			}
		}
	}
	out := map[string][]string{}
	for _, s := range specs {
		ref := gemPURL(s.name, versions[s.name])
		for _, d := range s.deps {
			if v := versions[d]; v != "" && !slices.Contains(out[ref], gemPURL(d, v)) {
				out[ref] = append(out[ref], gemPURL(d, v))
			}
		}
		slices.Sort(out[ref])
	}
	return out
}

func TestParseGemfileLockEdgesWithoutPlatformBuildsIsUnchanged(t *testing.T) {
	locks := map[string]string{
		"rails":                             "GEM\n  remote: https://rubygems.org/\n  specs:\n    actioncable (7.0.4)\n      actionpack (= 7.0.4)\n      nio4r (~> 2.0)\n    actionpack (7.0.4)\n      rack (~> 2.0)\n    nio4r (2.5.8)\n    rack (2.2.4)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (~> 7.0)\n",
		"git and path sections are ignored": "GIT\n  remote: https://example.com/x.git\n  specs:\n    x (0.1.0)\n      rack\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.4)\n    sinatra (3.0.0)\n      rack (~> 2.2)\n      x\n\nPLATFORMS\n  ruby\n",
		"a dependency on an unlocked gem":   "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0)\n      missing (>= 1)\n      b\n    b (1.1)\n",
	}
	for name, lock := range locks {
		t.Run(name, func(t *testing.T) {
			got := edgeMap(gemLockEdges([]byte(lock)))
			if want := legacyGemEdges(lock); !reflect.DeepEqual(got, want) {
				t.Errorf("edges = %v, want the previous %v", got, want)
			}
			checkGemEdgesAgainstLock(t, lock)
		})
	}
}

// manyGemBuilds returns n platform builds of version 1.0, named 1.0-p000, 1.0-p001, ... in version order.
func manyGemBuilds(n int) []gemBuild {
	out := make([]gemBuild, n)
	for i := range out {
		v := fmt.Sprintf("1.0-p%03d", i)
		out[i] = gemBuild{version: v, platform: gemPlatform(v)}
	}
	return out
}

// adversarialGemLock writes a Gemfile.lock with n platform builds of gem "base" and n platform builds of gem
// "top", each top build depending on base, and no generic or shared-platform build of base. On the unbounded
// rule every top build linked to every base build: n*n edges.
func adversarialGemLock(n int) []byte {
	var b strings.Builder
	b.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
	for i := range n {
		fmt.Fprintf(&b, "    base (1.0-b%05d-linux)\n", i)
	}
	for i := range n {
		fmt.Fprintf(&b, "    top (1.0-t%05d-linux)\n      base (= 1.0)\n", i)
	}
	b.WriteString("\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  top\n")
	return []byte(b.String())
}

// A small untrusted lockfile must not make the graph quadratic: with 6,000 builds on each side, every top
// build links to exactly one deterministic base build, and the work stays within a fixed allocation budget.
func TestGemfileLockAmbiguousBuildsStayLinear(t *testing.T) {
	const n = 6000
	data := adversarialGemLock(n)
	t.Logf("lockfile: %d bytes", len(data))

	deps := gemLockEdges(data)
	edges := 0
	for _, d := range deps {
		if !strings.HasPrefix(d.Ref, "pkg:gem/top@") {
			t.Fatalf("unexpected dependent %s", d.Ref)
		}
		if len(d.DependsOn) != 1 || d.DependsOn[0] != "pkg:gem/base@1.0-b00000-linux" {
			t.Fatalf("%s depends on %v, want only the first base build in version order", d.Ref, d.DependsOn)
		}
		edges += len(d.DependsOn)
	}
	if len(deps) != n || edges != n {
		t.Fatalf("got %d dependents and %d edges, want %d and %d", len(deps), edges, n, n)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_ = gemLockEdges(data)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("one parse: %d dependents, %d edges, %d bytes allocated", len(deps), edges, allocated)
	if allocated > 64<<20 {
		t.Fatalf("one parse allocated %d bytes, want at most 64 MiB", allocated)
	}
}

// Entry order does not change which representative build is chosen.
func TestGemfileLockRepresentativeIgnoresEntryOrder(t *testing.T) {
	const n = maxAmbiguousGemBuilds + 4
	forward := string(adversarialGemLock(n))
	lines := strings.Split(forward, "\n")
	// Reverse the base build lines (they follow the three header lines).
	base := lines[3 : 3+n]
	slices.Reverse(base)
	reversed := strings.Join(lines, "\n")
	a, b := gemLockEdges([]byte(forward)), gemLockEdges([]byte(reversed))
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("edges differ when base builds are reordered")
	}
}

// Past the edge budget a dependency links to the first build only. Dependents and dependency names are taken in
// sorted order, so the same dependencies get the budget every time.
func TestGemfileLockAmbiguousEdgesShareABudget(t *testing.T) {
	const lock = "GEM\n  specs:\n    a (1-q)\n    a (1-p)\n    b (1-q)\n    b (1-p)\n    m (1)\n      b\n      a\n    n (1)\n      a\n      one\n    one (1-java)\n"
	want := map[string][]string{
		gem("m@1"): {gem("a@1-p"), gem("a@1-q"), gem("b@1-p")},
		gem("n@1"): {gem("a@1-p"), gem("one@1-java")},
	}
	for range 20 {
		graph := newGemGraph()
		graph.edgeBudget = 3
		got := edgeMap(parseGemfileLockEdges([]byte(lock), graph))
		if guessed := map[string]int{"a": 1, "b": 1}; !reflect.DeepEqual(got, want) || !reflect.DeepEqual(graph.guessed, guessed) || graph.edgeBudget != 1 {
			t.Fatalf("edges = %v, guessed = %v, budget left = %d, want %v, %v and 1", got, graph.guessed, graph.edgeBudget, want, guessed)
		}
	}
}

// ambiguousGemLock has the most builds of base that a dependency links to and n builds of dependent, each linking to all of them.
func ambiguousGemLock(dependent string, n int) []byte {
	var b strings.Builder
	b.WriteString("GEM\n  specs:\n")
	for i := range maxAmbiguousGemBuilds {
		fmt.Fprintf(&b, "    base (1-b%d)\n", i)
	}
	for i := range n {
		fmt.Fprintf(&b, "    %s (1-t%d)\n      base\n", dependent, i)
	}
	return []byte(b.String())
}

// Splitting a lockfile does not raise the budget: it covers the whole scan.
func TestEnrichSharesTheGemEdgeBudgetAcrossLockfiles(t *testing.T) {
	const half = maxAmbiguousGemEdges/maxAmbiguousGemBuilds/2 + 1 // both lockfiles together are one or two dependents over
	dir := t.TempDir()
	for _, name := range []string{"x", "y"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "Gemfile.lock"), ambiguousGemLock(name, half), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc := &sbom.SBOM{}
	warnings := New().Enrich(t.Context(), dir, doc).Warnings
	edges := 0
	for _, d := range doc.Dependencies {
		edges += len(d.DependsOn)
	}
	over := 2*half - maxAmbiguousGemEdges/maxAmbiguousGemBuilds
	if want := maxAmbiguousGemEdges/maxAmbiguousGemBuilds*maxAmbiguousGemBuilds + over; edges != want {
		t.Errorf("edges = %d, want %d", edges, want)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], fmt.Sprintf("Gemfile.lock: %d dependencies ", over)) {
		t.Errorf("warnings = %q, want one that counts %d dependencies", warnings, over)
	}
}

// enrichGemLocks enriches an empty inventory from the lockfiles, each in its own directory.
func enrichGemLocks(t *testing.T, locks ...[]byte) (doc *sbom.SBOM, warnings []string) {
	t.Helper()
	dir := t.TempDir()
	for i, lock := range locks {
		sub := filepath.Join(dir, fmt.Sprint(i))
		if err := os.Mkdir(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "Gemfile.lock"), lock, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc = &sbom.SBOM{}
	return doc, New().Enrich(t.Context(), dir, doc).Warnings
}

// A dependency linked to one of many builds is a guess, so the enricher counts it across the scan's lockfiles.
func TestEnrichReportsGuessedGemBuilds(t *testing.T) {
	if _, warnings := enrichGemLocks(t, []byte(platformBuildsLock), adversarialGemLock(maxAmbiguousGemBuilds)); len(warnings) != 0 {
		t.Errorf("a graph without a guess warned: %q", warnings)
	}
	const n = maxAmbiguousGemBuilds + 1
	other := bytes.ReplaceAll(adversarialGemLock(n), []byte(" top "), []byte(" other "))
	_, warnings := enrichGemLocks(t, adversarialGemLock(n), []byte(platformBuildsLock), other)
	if want := fmt.Sprintf(`Gemfile.lock: %d dependencies name a gem with several builds ("base"), `, 2*n); len(warnings) != 1 || !strings.HasPrefix(warnings[0], want) {
		t.Errorf("warnings = %q, want one that starts with %q", warnings, want)
	}
}

// The warning names three gems and counts the rest. The names come from an untrusted file.
func TestGemGraphWarningNamesTheGems(t *testing.T) {
	graph := newGemGraph()
	graph.guessed = map[string]int{"d": 1, "b": 2, "a\x1b[31m": 3, "c" + strings.Repeat("c", 200): 4, "e": 5}
	want := `Gemfile.lock: 15 dependencies name a gem with several builds ("a\x1b[31m", "b", "` + strings.Repeat("c", 64) + `", and 2 more), `
	if got := graph.warning(); !strings.HasPrefix(got, want) {
		t.Errorf("warning = %q, want prefix %q", got, want)
	}
}

// A lockfile can hold every published platform build of a gem and no generic one. sass-embedded 1.77.8 has 27.
func TestEnrichLinksEveryPublishedBuildWithoutAGuess(t *testing.T) {
	const published = 27
	var b strings.Builder
	b.WriteString("GEM\n  specs:\n    jekyll-sass-converter (3.0.0)\n      sass-embedded (~> 1.54)\n")
	for i := range published {
		fmt.Fprintf(&b, "    sass-embedded (1.77.8-p%d)\n", i)
	}
	doc, warnings := enrichGemLocks(t, []byte(b.String()))
	if len(warnings) != 0 || len(doc.Dependencies) != 1 || len(doc.Dependencies[0].DependsOn) != published {
		t.Errorf("dependencies = %v, warnings = %q, want one row with %d builds and no warning", doc.Dependencies, warnings, published)
	}
}

// The graph keeps one row per build, so copies of a lockfile neither spend the edge budget nor count as guesses.
func TestEnrichCountsABuildLockedTwiceOnce(t *testing.T) {
	const most = maxAmbiguousGemEdges / maxAmbiguousGemBuilds
	doc, warnings := enrichGemLocks(t, ambiguousGemLock("x", most), ambiguousGemLock("x", most), ambiguousGemLock("x", most))
	if len(warnings) != 0 || len(doc.Dependencies) != most {
		t.Errorf("%d rows, warnings = %q, want %d rows and no warning", len(doc.Dependencies), warnings, most)
	}
	const n = maxAmbiguousGemBuilds + 1
	_, warnings = enrichGemLocks(t, adversarialGemLock(n), adversarialGemLock(n))
	if want := fmt.Sprintf("Gemfile.lock: %d dependencies ", n); len(warnings) != 1 || !strings.HasPrefix(warnings[0], want) {
		t.Errorf("warnings = %q, want one that starts with %q", warnings, want)
	}
}
