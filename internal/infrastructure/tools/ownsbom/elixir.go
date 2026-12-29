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
// capturing the OTP application name (group 1), the Hex package name (group 2) and the resolved version (group
// 3). The two names can differ (`"uuid": {:hex, :uuid_erl, …}`), and the application name can be the name of
// another package on Hex, so a component is never named after it. A non-Hex dep (`:git` / `:path`) does not
// match – it carries no Hex package version to catalog – and is skipped.
var hexEntry = regexp.MustCompile(`^\s*"([^"]+)":\s*\{\s*:hex\s*,\s*:([a-zA-Z0-9_]+)\s*,\s*"([^"]+)"`)

// hexEntryTail extracts the repository (group 1) and a literal outer checksum (group 2) after the dependency
// list. Older versions of Hex wrote neither, or
// only the repository. hexDepRepo extracts the `repo: "…"` option of a dep tuple. Hex reads a missing repository
// as hexDefaultRepo in both places; a package of an organization has one like "hexpm:acme".
//
// The outer checksum is the SHA-256 of the package archive. The hash after the version is the inner checksum:
// it covers files inside the archive and matches no file that Hex serves, so it is never reported.
var (
	hexEntryTail = regexp.MustCompile(`^\s*"([^"]+)"(?:\s*,\s*"([a-fA-F0-9]{64})"\s*[,}])?`)
	hexDepRepo   = regexp.MustCompile(`\brepo:\s*"([^"]+)"`)
)

const hexDefaultRepo = "hexpm"

// Starting after the version, skip the inner checksum, managers and dependencies.
// Commas inside dependency tuples or strings do not separate entry fields.
// Stop at this entry's closing brace even when another entry follows on the line.
func hexTailAfterVersion(rest string) []string {
	depth, commas := 0, 0
	quoted := false
	for i := 0; i < len(rest); i++ {
		if quoted {
			switch rest[i] {
			case '\\':
				i++
			case '"':
				quoted = false
			}
			continue
		}
		switch rest[i] {
		case '"':
			quoted = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth == 0 {
				return nil
			}
			depth--
		case ',':
			if depth == 0 {
				commas++
				if commas == 4 {
					return hexEntryTail.FindStringSubmatch(rest[i+1:])
				}
			}
		}
	}
	return nil
}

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
	hexRename       = regexp.MustCompile(`\bhex:\s*:([a-zA-Z0-9_]+)`)
	hexOptionalTrue = regexp.MustCompile(`\boptional:\s*true\b`)
)

// hexPkg is one Hex entry of a mix.lock. outer is its outer checksum as written, or "".
type hexPkg struct {
	app, name, version, repo, outer string
	reqs                            []hexReq
}

func (p hexPkg) purl() string { return "pkg:hex/" + p.name + "@" + p.version }

// hexReq is one dependency that an entry declares.
type hexReq struct {
	app, name, repo, rng string
	optional             bool
}

// firstGroup returns the first group of re's first match in s, or fallback when re does not match.
func firstGroup(re *regexp.Regexp, s, fallback string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return fallback
}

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
	// Pass 1: collect each Hex entry with its names, version, repository, and the deps tuples on its line. Two
	// passes are needed because a dep can name a package defined later in the (unordered) lockfile.
	var pkgs []hexPkg
	sc := bufio.NewScanner(bytes.NewReader(in.Content))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := stripInlineComment(sc.Text()) // a `# {:dep, "req"}` comment must not be read as a real dep tuple
		m := hexEntry.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		p := hexPkg{app: m[1], name: m[2], version: m[3], repo: hexDefaultRepo}
		if tail := hexTailAfterVersion(line[len(m[0]):]); tail != nil {
			p.repo, p.outer = tail[1], tail[2]
		}
		for _, dm := range hexDepTuple.FindAllStringSubmatch(line, -1) {
			app, opts := dm[1], dm[3]
			p.reqs = append(p.reqs, hexReq{
				app:      app,
				name:     firstGroup(hexRename, opts, app), // `hex: :real_package`: components are indexed by the real name
				repo:     firstGroup(hexDepRepo, opts, hexDefaultRepo),
				rng:      dm[2],
				optional: hexOptionalTrue.MatchString(opts),
			})
		}
		pkgs = append(pkgs, p)
	}
	if err := sc.Err(); err != nil {
		// Fail loud on a truncated / over-long-line lockfile (no silent undercount) – matches the package's
		// fail-loud doctrine + the other line-scan parsers (dart/gem/cargo/…).
		return nil, nil, fmt.Errorf("scan mix.lock: %w", err)
	}

	// Pass 2: use the application when it names the requested package and repository.
	// A rewritten key can only resolve to a unique package in that repository.
	type key struct{ name, repo string }
	type hexTarget struct{ name, repo, ref string }
	byApp := make(map[string]hexTarget)
	index := make(map[key]string)
	set := newComponentSet()
	outgoing := make(map[string][]hexReq)
	// Two applications, or two repositories, can lock one package version. Its checksum is kept when no two of
	// those entries disagree.
	checksums := make(map[string]LockChecksums)
	for _, p := range pkgs {
		ref := p.purl()
		byApp[p.app] = hexTarget{p.name, p.repo, ref}
		k := key{p.name, p.repo}
		if known, ok := index[k]; ok && known != ref {
			index[k] = "" // ambiguous
		} else {
			index[k] = ref
		}
		set.add(sbom.Component{Name: p.name, Version: p.version, PURL: ref, Location: in.Path, Scope: baseScope})
		outgoing[ref] = append(outgoing[ref], p.reqs...)
		if checksums[ref] == nil {
			checksums[ref] = LockChecksums{}
		}
		checksums[ref].Add(declaredSHA256(p.outer))
	}
	// Multiple application names can refer to one component. Emit its edges once.
	var deps []sbom.Dependency
	for ref, reqs := range outgoing {
		byTarget := map[string]string{}
		targetOptional := map[string]bool{}
		for _, r := range reqs {
			t := index[key{r.name, r.repo}]
			if target, ok := byApp[r.app]; ok && target.name == r.name {
				if r.repo != target.repo {
					continue
				}
				t = target.ref
			}
			if t == "" || t == ref {
				continue
			}
			// Keep the required declaration and its range. For equally strong
			// aliases, use the first nonempty range in lexical order.
			if optional, exists := targetOptional[t]; exists {
				if !optional && r.optional {
					continue
				}
				if prior := byTarget[t]; optional == r.optional && (r.rng == "" || prior != "" && prior <= r.rng) {
					continue
				}
			}
			targetOptional[t] = r.optional
			byTarget[t] = r.rng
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
	for i := range comps {
		sums := checksums[comps[i].PURL]
		for algorithm, values := range sums {
			if len(values) == 0 {
				in.ChecksumConflicts.record(comps[i].PURL, algorithm)
			}
		}
		comps[i].Checksums = sums.Agreed()
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL }) // deterministic order (mirror swift/dart)
	sort.SliceStable(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}
