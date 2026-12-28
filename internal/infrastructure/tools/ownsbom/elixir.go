package ownsbom

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"regexp"
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// hexEntry matches a mix.lock Hex dependency line:
//
//	"app": {:hex, :pkg, "1.2.3", "hash", [:mix], [deps...], "hexpm", "hash"},
//
// capturing the application, package and version. Only the package names the component.
// The application distinguishes lock entries when several versions of the same package occur.
// Non-Hex dependencies have no Hex package version and are skipped.
var hexEntry = regexp.MustCompile(`^\s*"([^"]+)":\s*\{\s*:hex\s*,\s*:([a-zA-Z0-9_]+)\s*,\s*"([^"]+)"`)

// hexDepTuple matches a nested dependency tuple inside a mix.lock entry's deps list:
//
//	{:dep_name, "~> 1.0", [hex: :real_package, optional: true]}
//
// capturing the dependency's atom name (group 1), its declared version requirement (group 2), and the
// tuple's option tail up to its closing brace (group 3), from which the OPTIONAL `hex: :real_package`
// rename and the `optional: true` flag are read (see hexRename / hexOptionalTrue). The outer
// `{:hex, :pkg, "ver"}` tuple never matches (`:pkg` is an atom, not a quoted string, so there is no
// `:name, "…"` shape after it); `[^}]` keeps the captured tail inside the current tuple.
var hexDepTuple = regexp.MustCompile(`\{\s*:([a-zA-Z0-9_]+)\s*,\s*"([^"]*)"([^}]*)`)

// hexRename extracts a `hex: :real_package` rename from a dep tuple's option tail; hexOptionalTrue detects
// the `optional: true` flag. A dep with `optional: false` or no flag is a required edge; `optional: true`
// records a parent-declared optional edge (emitted as a separate Dependency with Optional set).
var (
	// The repository follows the dependency list. Older locks omit the final checksum.
	hexEntryRepo    = regexp.MustCompile(`\]\s*,\s*"([^"]+)"\s*(?:,\s*(?:"[^"]*"|nil)\s*)?\}`)
	hexDepRepo      = regexp.MustCompile(`\brepo:\s*"([^"]+)"`)
	hexRename       = regexp.MustCompile(`\bhex:\s*:([a-zA-Z0-9_]+)`)
	hexOptionalTrue = regexp.MustCompile(`\boptional:\s*true\b`)
)

// Elixir is the owned Elixir/Erlang parser: it reads a mix.lock – the resolved dependency
// set of a Mix project – into Hex components (pkg:hex/<name>@<version>, OSV ecosystem "Hex"). mix.lock is an
// Elixir map literal; each Hex entry is `"app": {:hex, :pkg, "version", …}`, and a component is named after
// `:pkg`, the name Hex and its advisories use. Only Hex deps are cataloged (a :git/:path dep has no Hex package
// version). Vendor-neutral: a bounded line-scan, no third-party Elixir library. mix.lock is flat (no inline
// prod/dev split), so all deps take the path's base scope.
type Elixir struct{}

// Ecosystem identifies this parser's package ecosystem (the Hex PURL type).
func (Elixir) Ecosystem() string { return "hex" }

// Markers are the lockfile basenames Elixir claims.
func (Elixir) Markers() []string { return []string{"mix.lock"} }

// Parse extracts the resolved Hex packages from a mix.lock as hex components.
func (Elixir) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	baseScope := in.PathScope()
	// Pass 1: collect each Hex entry with its name, version, and the deps tuples on its line. Two passes are
	// needed because a dep can name a package defined later in the (unordered) lockfile.
	type hexReq struct {
		app, name, repo, rng string
		optional             bool
	}
	type hexPkg struct {
		app, name, repo, version string
		reqs                     []hexReq
	}
	var pkgs []hexPkg
	sc := bufio.NewScanner(bytes.NewReader(in.Content))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := stripInlineComment(sc.Text()) // a `# {:dep, "req"}` comment must not be read as a real dep tuple
		m := hexEntry.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		p := hexPkg{app: m[1], name: m[2], version: m[3], repo: "hexpm"}
		if repo := hexEntryRepo.FindStringSubmatch(line); repo != nil {
			p.repo = repo[1]
		}
		for _, dm := range hexDepTuple.FindAllStringSubmatch(line, -1) {
			name, opts := dm[1], dm[3]
			if rn := hexRename.FindStringSubmatch(opts); rn != nil { // `hex: :real_package`: components are indexed by the real name
				name = rn[1]
			}
			req := hexReq{app: dm[1], name: name, rng: dm[2], optional: hexOptionalTrue.MatchString(opts)}
			if repo := hexDepRepo.FindStringSubmatch(opts); repo != nil {
				req.repo = repo[1]
			}
			p.reqs = append(p.reqs, req)
		}
		pkgs = append(pkgs, p)
	}
	if err := sc.Err(); err != nil {
		// Fail loud on a truncated / over-long-line lockfile (no silent undercount) – matches the package's
		// fail-loud doctrine + the other line-scan parsers (dart/gem/cargo/…).
		return nil, nil, fmt.Errorf("scan mix.lock: %w", err)
	}

	// Match the lock key only when the package also agrees. For rewritten keys,
	// fall back to a unique package within the requested repository.
	type key struct{ name, repo string }
	byApp := make(map[string]hexPkg)
	index := make(map[key]string)
	set := newComponentSet()
	outgoing := make(map[string][]hexReq)
	purlOf := func(p hexPkg) string { return "pkg:hex/" + p.name + "@" + p.version }
	for _, p := range pkgs {
		ref := purlOf(p)
		byApp[p.app] = p
		for _, k := range []key{{p.name, p.repo}, {name: p.name}} {
			if known, ok := index[k]; ok && known != ref {
				index[k] = "" // ambiguous
			} else {
				index[k] = ref
			}
		}
		set.add(sbom.Component{Name: p.name, Version: p.version, PURL: ref, Location: in.Path, Scope: baseScope})
		outgoing[ref] = append(outgoing[ref], p.reqs...)
	}
	// Multiple application names can refer to one component. Emit its edges once.
	var deps []sbom.Dependency
	for ref, reqs := range outgoing {
		seen := map[string]bool{ref: true}
		byTarget := map[string]string{}
		targetOptional := map[string]bool{}
		for _, r := range reqs {
			t := index[key{r.name, r.repo}]
			if target, ok := byApp[r.app]; ok && target.name == r.name {
				if r.repo != "" && r.repo != target.repo {
					continue
				}
				t = purlOf(target)
			}
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			targetOptional[t] = r.optional
			if r.rng != "" {
				byTarget[t] = r.rng
			}
		}
		// Split required from parent-declared-optional edges into separate Dependency records, mirroring the
		// poetry/yarn/npm parsers, so a consumer can tell an optional edge from a required one.
		var required, optional []string
		for t, isOptional := range targetOptional {
			if isOptional {
				optional = append(optional, t)
			} else {
				required = append(required, t)
			}
		}
		sort.Strings(required)
		sort.Strings(optional)
		if len(required) > 0 {
			deps = append(deps, sbom.Dependency{Ref: ref, DependsOn: required, Scope: baseScope, RequestedRanges: rangesFor(required, byTarget)})
		}
		if len(optional) > 0 {
			deps = append(deps, sbom.Dependency{Ref: ref, DependsOn: optional, Scope: baseScope, Optional: true, RequestedRanges: rangesFor(optional, byTarget)})
		}
	}
	comps := set.components()
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL }) // deterministic order (mirror swift/dart)
	sort.SliceStable(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}
