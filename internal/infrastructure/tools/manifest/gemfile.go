package manifest

import (
	"bufio"
	"bytes"
	"maps"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// gemRubyPlatform is the platform of a gem build whose locked version carries no platform suffix: the
// generic build Bundler installs when no platform-specific build matches.
const gemRubyPlatform = "ruby"

// maxGemFallbackEdges bounds, for one scan, the edges added by linking a dependency to every build of a gem.
// Every other rule adds one edge per dependency line; this one multiplies dependents by builds, so without a
// bound a small lockfile can declare more edges than fit in memory.
const maxGemFallbackEdges = 100_000

// gemBuilds holds the locked builds of one gem. Each build is its PURL.
type gemBuilds struct {
	all        []string
	byPlatform map[string]string // platform -> the build locked for it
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
//     resolves to. These edges are taken from fallbackBudget; a dependency whose builds no longer fit gets no
//     edge and is counted in unlinked, so the caller can report the gap.
//
// The result does not depend on the order of entries in the lockfile: dependents and their targets are both
// sorted, and duplicate entries merge.
func parseGemfileLockEdges(data []byte, fallbackBudget *int) (edges []sbom.Dependency, unlinked int) {
	builds := map[string]*gemBuilds{}      // gem name -> its locked builds
	depsOf := map[string]map[string]bool{} // build PURL -> dependency gem names
	platformOf := map[string]string{}      // build PURL -> platform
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
			if _, seen := depsOf[cur]; !seen {
				platform := gemPlatform(ver)
				platformOf[cur] = platform
				depsOf[cur] = map[string]bool{}
				if builds[name] == nil {
					builds[name] = &gemBuilds{byPlatform: map[string]string{}}
				}
				builds[name].add(cur, platform)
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

	refs := make([]string, 0, len(depsOf))
	for ref := range depsOf {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	out := make([]sbom.Dependency, 0, len(refs))
	for _, ref := range refs {
		var on []string
		for _, dep := range slices.Sorted(maps.Keys(depsOf[ref])) { // sorted: the order decides who gets the budget
			targets := resolveGemBuild(builds[dep], platformOf[ref])
			if len(targets) > 1 {
				if len(targets) > *fallbackBudget {
					unlinked++
					continue
				}
				*fallbackBudget -= len(targets)
			}
			for _, p := range targets {
				if p != ref {
					on = append(on, p)
				}
			}
		}
		if len(on) == 0 {
			continue
		}
		slices.Sort(on)
		out = append(out, sbom.Dependency{Ref: ref, DependsOn: on})
	}
	return out, unlinked
}

// add records a build. The first build listed for a platform is the one that platform resolves to.
func (g *gemBuilds) add(purl, platform string) {
	g.all = append(g.all, purl)
	if _, ok := g.byPlatform[platform]; !ok {
		g.byPlatform[platform] = purl
	}
}

// resolveGemBuild picks the build(s) of a dependency that a build for platform links to, following the order
// documented on parseGemfileLockEdges. An unlocked dependency (no builds) yields nothing.
func resolveGemBuild(gem *gemBuilds, platform string) []string {
	if gem == nil {
		return nil
	}
	for _, p := range []string{platform, gemRubyPlatform} {
		if build, ok := gem.byPlatform[p]; ok {
			return []string{build}
		}
	}
	return gem.all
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
