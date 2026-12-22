package manifest

import (
	"bufio"
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// gemRubyPlatform is the platform of a gem build whose locked version carries no platform suffix: the
// generic build Bundler installs when no platform-specific build matches.
const gemRubyPlatform = "ruby"

// maxAmbiguousGemBuilds is the most builds of one gem that a dependency may link to when the lockfile does
// not say which build it resolves to. Above it, the dependency links to a single representative build. A
// lockfile can hold every published build of a gem and no generic one: sass-embedded 1.77.8 has 27.
const maxAmbiguousGemBuilds = 64

// maxAmbiguousGemEdges bounds, for one scan, the edges of dependencies that link to every build. Without it a
// 16 MB lockfile can still turn 1.4 million dependency lines into 23 million edges.
const maxAmbiguousGemEdges = 100_000

// gemGraph is what the Gemfile.locks of one scan share.
type gemGraph struct {
	seen       map[string]bool // builds that already have their edges; mergeEdges keeps the first row of a build
	edgeBudget int             // what is left of maxAmbiguousGemEdges
	guessed    map[string]int  // gem name -> dependencies linked to one of its builds by guess
}

func newGemGraph() *gemGraph {
	return &gemGraph{seen: map[string]bool{}, edgeBudget: maxAmbiguousGemEdges, guessed: map[string]int{}}
}

// warning states how many dependencies were guessed and on which gems, or is "" when there are none.
func (g *gemGraph) warning() string {
	if len(g.guessed) == 0 {
		return ""
	}
	total := 0
	for _, n := range g.guessed {
		total += n
	}
	const shown = 3
	gems := slices.Sorted(maps.Keys(g.guessed))
	names := make([]string, 0, shown+1)
	for _, gem := range gems[:min(shown, len(gems))] {
		names = append(names, fmt.Sprintf("%.64q", gem)) // the lockfile is untrusted: quoted and cut
	}
	if more := len(gems) - shown; more > 0 {
		names = append(names, fmt.Sprintf("and %d more", more))
	}
	return fmt.Sprintf("Gemfile.lock: %d dependencies name a gem with several builds (%s), none for a matching platform, and are linked to one of them only, because all of them would exceed the limit of %d builds per gem or %d such edges per scan; the Ruby dependency graph is incomplete", total, strings.Join(names, ", "), maxAmbiguousGemBuilds, maxAmbiguousGemEdges)
}

// gemBuild is one locked build of a gem: the full locked version as written (for example
// "1.19.5-x86_64-linux-musl") and the platform it was built for.
type gemBuild struct {
	version  string
	platform string
}

// parseGemfileLockEdges reconstructs the RubyGems dependency graph from a Gemfile.lock. Syft catalogs gems as
// a flat component list with no edges, so dependency paths are missing for Ruby; this rebuilds them from the
// lockfile's GEM > specs section, where each gem build lists its direct dependencies indented beneath it.
// Edges are keyed by PURL (pkg:gem/<name>@<locked version>) to match the component identities, which keep the
// platform suffix of a platform build, so they connect in the graph.
//
// Each build keeps its own dependencies: `nokogiri (1.19.5-x86_64-linux-musl)` and the source build
// `nokogiri (1.19.5)` are separate nodes, and only the build that lists `mini_portile2` depends on it.
//
// A dependency names a gem, not a build. When that gem has several locked builds, the edge goes to exactly
// one of them, chosen in this order:
//  1. the build for the same platform as the dependent build;
//  2. otherwise the generic `ruby` build (no platform suffix);
//  3. otherwise, when the gem has a single build, that build;
//  4. otherwise every build of the gem, because the lockfile does not say which one the dependent build
//     resolves to, as long as the gem has at most maxAmbiguousGemBuilds builds and the edge budget of the
//     scan still covers them;
//  5. otherwise one build: the first in sorted version order. graph counts these dependencies, so the scan can
//     say that the graph is incomplete.
//
// Rule 5 bounds the work. A scanned lockfile is untrusted, and linking every dependent build to every build
// of its dependency is quadratic: 6,000 builds of one gem depending on a gem with 6,000 builds would make 36
// million edges from a 232 KB file. With the bounds, a scan has at most one edge per dependency line of a
// build plus maxAmbiguousGemEdges, so the edge count is linear in the size of the lockfiles.
//
// A build that graph has already seen in another lockfile of the scan is left out.
//
// The result does not depend on the order of entries in the lockfile: dependents and their targets are both
// sorted, the representative of rule 5 is chosen by sorted version, and duplicate entries merge.
func parseGemfileLockEdges(data []byte, graph *gemGraph) []sbom.Dependency {
	builds := map[string][]gemBuild{}      // gem name -> its locked builds
	depsOf := map[string]map[string]bool{} // build PURL -> dependency gem names
	buildOf := map[string]gemBuild{}       // build PURL -> build
	nameOf := map[string]string{}          // build PURL -> gem name
	var cur string                         // PURL of the build whose dependencies are being read

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	inSpecs := false
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		// Section transitions: a non-indented, non-empty line ends the GEM/specs block.
		if line != "" && !strings.HasPrefix(line, " ") {
			inSpecs = line == "GEM"
			cur = ""
			continue
		}
		if !inSpecs {
			continue
		}
		if trimmed == "specs:" {
			cur = ""
			continue
		}
		switch countIndent(line) {
		case 4: // a gem build: "    name (version[-platform])"
			name, ver, ok := parseGemSpecLine(trimmed)
			if !ok {
				cur = ""
				continue
			}
			cur = gemPURL(name, ver)
			if _, seen := buildOf[cur]; !seen {
				b := gemBuild{version: ver, platform: gemPlatform(ver)}
				buildOf[cur] = b
				nameOf[cur] = name
				builds[name] = append(builds[name], b)
				depsOf[cur] = map[string]bool{}
			}
		case 6: // a dependency of the current build: "      depname (constraint)"
			if cur == "" {
				continue
			}
			if dep := depName(trimmed); dep != "" {
				depsOf[cur][dep] = true
			}
		}
	}

	index := make(map[string]gemBuildIndex, len(builds))
	for name, bs := range builds {
		index[name] = newGemBuildIndex(bs)
	}

	refs := make([]string, 0, len(depsOf))
	for ref := range depsOf {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	out := make([]sbom.Dependency, 0, len(refs))
	for _, ref := range refs {
		if graph.seen[ref] {
			continue
		}
		from := buildOf[ref]
		targets := map[string]bool{}
		for _, dep := range slices.Sorted(maps.Keys(depsOf[ref])) { // sorted: the order decides who gets the budget
			targetBuilds, guess := index[dep].resolve(from.platform)
			if n := len(targetBuilds); n > graph.edgeBudget && n > 1 {
				targetBuilds, guess = targetBuilds[:1], true
			} else if n > 1 {
				graph.edgeBudget -= n
			}
			if guess {
				graph.guessed[dep]++
			}
			for _, b := range targetBuilds {
				if p := gemPURL(dep, b.version); p != ref {
					targets[p] = true
				}
			}
		}
		if len(targets) == 0 {
			continue
		}
		on := make([]string, 0, len(targets))
		for p := range targets {
			on = append(on, p)
		}
		slices.Sort(on)
		graph.seen[ref] = true
		out = append(out, sbom.Dependency{Ref: ref, DependsOn: on})
	}
	return out
}

// gemBuildIndex answers resolveGemBuild for one gem in constant time per call, so resolving every
// dependency of every build stays linear in the lockfile size.
type gemBuildIndex struct {
	sorted     []gemBuild          // every build, by version string
	byPlatform map[string]gemBuild // platform -> first build for it in sorted order
}

func newGemBuildIndex(builds []gemBuild) gemBuildIndex {
	sorted := slices.Clone(builds)
	slices.SortFunc(sorted, func(a, b gemBuild) int { return strings.Compare(a.version, b.version) })
	byPlatform := make(map[string]gemBuild, len(sorted))
	for _, b := range sorted {
		if _, ok := byPlatform[b.platform]; !ok {
			byPlatform[b.platform] = b
		}
	}
	return gemBuildIndex{sorted: sorted, byPlatform: byPlatform}
}

// resolve picks the build(s) of this gem that a build for platform links to, following the order documented
// on parseGemfileLockEdges. A gem with no locked builds yields nothing. guess reports rule 5.
func (x gemBuildIndex) resolve(platform string) (builds []gemBuild, guess bool) {
	if len(x.sorted) == 0 {
		return nil, false
	}
	if b, ok := x.byPlatform[platform]; ok {
		return []gemBuild{b}, false
	}
	if b, ok := x.byPlatform[gemRubyPlatform]; ok {
		return []gemBuild{b}, false
	}
	if len(x.sorted) <= maxAmbiguousGemBuilds {
		return x.sorted, false
	}
	return x.sorted[:1], true
}

// resolveGemBuild picks the build(s) of a dependency that a build for platform links to, following the order
// documented on parseGemfileLockEdges. An unlocked dependency (no builds) yields nothing.
func resolveGemBuild(candidates []gemBuild, platform string) []gemBuild {
	builds, _ := newGemBuildIndex(candidates).resolve(platform)
	return builds
}

// gemPlatform returns the platform a locked version was built for: the text after the first "-", or "ruby"
// for a version without a platform suffix. RubyGems versions never contain "-" (a prerelease is written with
// a dot), so the first "-" starts the platform.
func gemPlatform(version string) string {
	if _, platform, ok := strings.Cut(version, "-"); ok && platform != "" {
		return platform
	}
	return gemRubyPlatform
}

func gemPURL(name, version string) string {
	return "pkg:gem/" + name + "@" + version
}

func countIndent(line string) int {
	n := 0
	for _, r := range line {
		if r != ' ' {
			break
		}
		n++
	}
	return n
}

// parseGemSpecLine parses "name (1.2.3)" -> ("name","1.2.3",true). Lines with a
// version constraint (operators) are dependency lines, not spec lines.
func parseGemSpecLine(s string) (name, version string, ok bool) {
	open := strings.LastIndex(s, " (")
	if open < 0 || !strings.HasSuffix(s, ")") {
		return "", "", false
	}
	name = strings.TrimSpace(s[:open])
	version = strings.TrimSuffix(s[open+2:], ")")
	// A resolved spec version is a bare version (no constraint operators / commas).
	if name == "" || version == "" || strings.ContainsAny(version, "~><=,") {
		return "", "", false
	}
	return name, version, true
}

func depName(s string) string {
	if i := strings.Index(s, " ("); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ":") {
		return ""
	}
	return s
}
