package manifest

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

// gemLockEdges parses a lockfile that stays inside the scan's budget for links to every build.
func gemLockEdges(t *testing.T, data []byte) []sbom.Dependency {
	t.Helper()
	budget := maxGemFallbackEdges
	edges, unlinked := parseGemfileLockEdges(data, &budget)
	if unlinked != 0 {
		t.Errorf("%d dependencies have no edge", unlinked)
	}
	return edges
}

func edgeMap(deps []sbom.Dependency) map[string][]string {
	out := make(map[string][]string, len(deps))
	for _, d := range deps {
		out[d.Ref] = d.DependsOn
	}
	return out
}

func TestParseGemfileLockEdgesKeepsEachPlatformBuildsDependencies(t *testing.T) {
	got := edgeMap(gemLockEdges(t, []byte(platformBuildsLock)))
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
	for _, d := range gemLockEdges(t, []byte(lock)) {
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
	b := func(versions ...string) *gemBuilds {
		g := &gemBuilds{byPlatform: map[string]string{}}
		for _, v := range versions {
			g.add(v, gemPlatform(v))
		}
		return g
	}
	cases := []struct {
		name       string
		candidates *gemBuilds
		platform   string
		want       []string
	}{
		{"same platform wins over generic", b("1.0", "1.0-java"), "java", []string{"1.0-java"}},
		{"generic when the platform has no build", b("1.0", "1.0-java"), "x86_64-linux-musl", []string{"1.0"}},
		{"generic parent takes the generic build", b("1.0-java", "1.0"), "ruby", []string{"1.0"}},
		{"single build always", b("1.0-java"), "ruby", []string{"1.0-java"}},
		{"no match and no generic links every build", b("1.0-arm64-darwin", "1.0-java"), "x86_64-linux-musl", []string{"1.0-arm64-darwin", "1.0-java"}},
		{"unlocked dependency", nil, "ruby", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resolveGemBuild(c.candidates, c.platform); !slices.Equal(got, c.want) {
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
	want := gemLockEdges(t, []byte(platformBuildsLock))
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
		if got := gemLockEdges(t, []byte(lock)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s order changed the edges:\n got %v\nwant %v", name, got, want)
		}
	}
}

func TestParseGemfileLockEdgesMergesDuplicateEntries(t *testing.T) {
	lock := "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0)\n      b\n    b (2.0)\n\nGEM\n  remote: https://gems.example/\n  specs:\n    a (1.0)\n      c\n    c (3.0)\n"
	got := edgeMap(gemLockEdges(t, []byte(lock)))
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
			got := edgeMap(gemLockEdges(t, []byte(lock)))
			if want := legacyGemEdges(lock); !reflect.DeepEqual(got, want) {
				t.Errorf("edges = %v, want the previous %v", got, want)
			}
			checkGemEdgesAgainstLock(t, lock)
		})
	}
}

// foreignBuildsLock locks builds of h and k that share no platform, so each k resolves h to every build.
func foreignBuildsLock(targets, dependents int) string {
	var b strings.Builder
	b.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
	for i := range targets {
		fmt.Fprintf(&b, "    h (1-p%d)\n", i)
	}
	for i := range dependents {
		fmt.Fprintf(&b, "    k (1-q%d)\n      h\n      only\n", i)
	}
	b.WriteString("    only (1-java)\n")
	return b.String()
}

func TestParseGemfileLockEdgesBoundsLinksToEveryBuild(t *testing.T) {
	budget := 7
	edges, unlinked := parseGemfileLockEdges([]byte(foreignBuildsLock(3, 4)), &budget)
	h := []string{gem("h@1-p0"), gem("h@1-p1"), gem("h@1-p2")}
	only := gem("only@1-java")
	want := map[string][]string{
		gem("k@1-q0"): append(slices.Clone(h), only),
		gem("k@1-q1"): append(slices.Clone(h), only),
		gem("k@1-q2"): {only}, // the budget has room for one more edge, not for all three builds
		gem("k@1-q3"): {only},
	}
	if got := edgeMap(edges); !reflect.DeepEqual(got, want) {
		t.Errorf("edges = %v, want %v", got, want)
	}
	if unlinked != 2 || budget != 1 {
		t.Errorf("unlinked = %d, budget left = %d, want 2 and 1", unlinked, budget)
	}
}

func TestParseGemfileLockEdgesSpendsTheBudgetInNameOrder(t *testing.T) {
	const lock = "GEM\n  specs:\n    a (1-p)\n    a (1-q)\n    b (1-p)\n    b (1-q)\n    m (1)\n      b\n      a\n"
	for range 20 {
		budget := 2
		edges, unlinked := parseGemfileLockEdges([]byte(lock), &budget)
		if want := []string{gem("a@1-p"), gem("a@1-q")}; unlinked != 1 || !slices.Equal(edgeMap(edges)[gem("m@1")], want) {
			t.Fatalf("edges = %v, unlinked = %d, want %v and 1", edges, unlinked, want)
		}
	}
}

// The budget covers the whole scan, so splitting the lockfile does not raise it.
func TestEnrichReportsGemDependenciesLeftWithoutAnEdge(t *testing.T) {
	enrich := func(t *testing.T, locks ...string) (*sbom.SBOM, []string) {
		t.Helper()
		dir := t.TempDir()
		for i, lock := range locks {
			sub := filepath.Join(dir, fmt.Sprint(i))
			if err := os.Mkdir(sub, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sub, "Gemfile.lock"), []byte(lock), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		doc := &sbom.SBOM{}
		return doc, New().Enrich(t.Context(), dir, doc).Warnings
	}

	if _, warnings := enrich(t, platformBuildsLock); len(warnings) != 0 {
		t.Errorf("a complete graph warned: %q", warnings)
	}

	const builds = 250 // 62,500 links per lockfile: one fits in the budget, two do not
	first := foreignBuildsLock(builds, builds)
	doc, warnings := enrich(t, first, strings.ReplaceAll(first, "k (1-q", "m (1-q"))
	edges := 0
	for _, d := range doc.Dependencies {
		edges += len(d.DependsOn)
	}
	if want := maxGemFallbackEdges + 2*builds; edges != want {
		t.Errorf("edges = %d, want %d", edges, want)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "Gemfile.lock: 100 dependencies ") {
		t.Errorf("warnings = %q, want one that counts 100 dependencies", warnings)
	}
}
