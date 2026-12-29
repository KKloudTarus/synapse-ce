package ownsbom

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// UV is the owned Python-via-uv parser. It reads registry-backed packages from uv.lock [[package]] blocks and
// emits normalized PyPI components plus the resolved dependency graph.
//
// Only packages with a non-empty name, concrete resolved version, and canonical registry source are emitted.
// Local, editable, virtual, Git, and direct-URL package sources are skipped. Each package's resolved
// `dependencies = [{ name = "..." }, ...]` array becomes package-to-package edges, resolved against the
// emitted components (resolution-as-filter): an edge to a name that is not an emitted component, or to a name
// that resolves ambiguously to more than one version (a universal lock listing several versions of the same
// name), is dropped so a wrong edge is never invented. optional/dev dependency groups are deferred (they are
// separate sub-tables and carry conditional/dev scope), keeping the emitted graph the production runtime one.
//
// The parser targets uv's canonical generated TOML layout, uses only the Go standard library, and performs no
// network or external-command execution.
type UV struct{}

// Ecosystem returns the package ecosystem for uv components.
func (UV) Ecosystem() string {
	return "pypi"
}

// Markers returns the expected lockfile basename.
func (UV) Markers() []string {
	return []string{"uv.lock"}
}

type uvPackage struct {
	name     string
	version  string
	registry bool
	deps     []string
	hashes   []string
}

func uvTOMLAssignment(line string) (key string, value string, ok bool) {
	i := strings.IndexByte(line, '=')
	if i <= 0 {
		return "", "", false
	}

	key = strings.TrimSpace(line[:i])
	value = strings.TrimSpace(line[i+1:])

	if key == "" || value == "" {
		return "", "", false
	}

	return key, value, true
}

func uvBareKey(key string) bool {
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return key != ""
}

func uvRegistrySource(value string) bool {
	value = strings.TrimSpace(value)

	if len(value) < 2 || value[0] != '{' || value[len(value)-1] != '}' {
		return false
	}

	inner := strings.TrimSpace(value[1 : len(value)-1])

	key, rawValue, ok := uvTOMLAssignment(inner)
	if !ok || key != "registry" {
		return false
	}

	rawValue = strings.TrimSpace(rawValue)
	registry := strings.TrimSpace(tomlString(rawValue))
	if registry == "" {
		return false
	}

	// Accept only the canonical single-field form:
	// source = { registry = "..." }
	return rawValue == `"`+registry+`"`
}

// uvDependencyNames extracts the dependency package names from a uv.lock `dependencies` inline-table array
// (`[{ name = "a" }, { name = "b", marker = "..." }]`), which may span several lines. Each entry's name is
// uv's always-first field, read as the first quoted string of the object, so an `extra = [...]` or `marker`
// field on the same entry is ignored. The scan is TOML comment- and string-aware: a `{`/`}` (or a `name`
// token) inside a basic ("...") or literal ('...') string, or after an unquoted `#` comment, is NOT treated
// as structure, so a commented-out `# { name = "x" }` entry or a marker string containing a brace never
// produces a false edge. `{`/`}` depth delimits top-level entries; the array's own `[]` are ignored here (the
// caller handles multi-line accumulation).
func uvDependencyNames(arrayText string) []string {
	var names []string
	depth := 0
	start := -1
	for i, c := range uvStructure(arrayText) {
		switch c {
		case '{':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					if n := uvFirstName(arrayText[start:i]); n != "" {
						names = append(names, n)
					}
					start = -1
				}
			}
		}
	}
	return names
}

// uvStringEnd returns the closing quote's index or len(text) for an
// unfinished string. In triple-quoted TOML, one or two raw quotes are
// content, even immediately before the three closing quotes.
func uvStringEnd(text string, start int) int {
	quote := text[start]
	i := start + 1
	triple := i+1 < len(text) && text[i] == quote && text[i+1] == quote
	if triple {
		i += 2
	}
	for ; i < len(text); i++ {
		if quote == '"' && text[i] == '\\' {
			i++
			continue
		}
		if text[i] != quote {
			continue
		}
		if !triple {
			return i
		}
		run := 1
		for run < 5 && i+run < len(text) && text[i+run] == quote {
			run++
		}
		i += run - 1
		if run >= 3 {
			return i
		}
	}
	return len(text)
}

// uvStructure visits delimiters outside quoted strings and comments. uv emits each
// artifact as one inline table, even when the wheels array spans several lines.
func uvStructure(text string) iter.Seq2[int, byte] {
	return func(yield func(int, byte) bool) {
		for i := 0; i < len(text); i++ {
			c := text[i]
			switch {
			case c == '#':
				for i < len(text) && text[i] != '\n' {
					i++
				}
			case c == '"' || c == '\'':
				i = uvStringEnd(text, i)
			case c == '[' || c == ']' || c == '{' || c == '}' || c == ',':
				if !yield(i, c) {
					return
				}
			}
		}
	}
}

func uvNetBrackets(line string) int {
	net := 0
	for _, c := range uvStructure(line) {
		switch c {
		case '[':
			net++
		case ']':
			net--
		}
	}
	return net
}

// uvArtifactHashes reads only direct hash fields. A URL or comment can itself
// contain commas, braces or text that looks like a hash assignment.
func uvArtifactHashes(line string, hashes []string) []string {
	depth, start := 0, 0
	for i, c := range uvStructure(line) {
		switch c {
		case '{':
			depth++
			if depth == 1 {
				start = i + 1
			}
		case ',', '}':
			if depth == 1 {
				if hash := uvArtifactHash(line[start:i]); hash != "" {
					hashes = append(hashes, hash)
				}
				start = i + 1
			}
			if c == '}' && depth > 0 {
				depth--
			}
		}
	}
	return hashes
}

func uvArtifactHash(field string) string {
	key, value, ok := uvTOMLAssignment(field)
	if !ok || key != "hash" || len(value) < 2 || value[len(value)-1] != value[0] || (value[0] != '"' && value[0] != '\'') {
		return ""
	}
	alg, digest, _ := strings.Cut(value[1:len(value)-1], ":")
	// uv writes hex. Reject base64 even though other lockfile formats accept it.
	name, canonical, valid := sbom.CanonicalHexDigest(alg, digest)
	if !valid || !strings.EqualFold(canonical, digest) || !strings.EqualFold(name, alg) {
		return ""
	}
	return name + ":" + canonical
}

// uvFirstName reads the `name = "..."` value from a dependency inline-table object's content. uv always
// serializes name as the object's first field, so this requires the object to start with the `name` key and
// returns the first double-quoted string after its `=`; anything else yields "" (no guessed name).
func uvFirstName(obj string) string {
	s := strings.TrimSpace(obj)
	if !strings.HasPrefix(s, "name") {
		return ""
	}
	s = strings.TrimSpace(s[len("name"):])
	if !strings.HasPrefix(s, "=") {
		return ""
	}
	s = s[1:]
	a := strings.IndexByte(s, '"')
	if a < 0 {
		return ""
	}
	rest := s[a+1:]
	b := strings.IndexByte(rest, '"')
	if b < 0 {
		return ""
	}
	return rest[:b]
}

// Parse extracts resolved registry packages from a uv.lock file as deterministic PyPI components and the
// resolved dependency edges between them.
func (UV) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	scope := in.PathScope()

	// Pass 1: collect every [[package]] block (name, version, source, resolved dependency names).
	var pkgs []uvPackage
	var cur uvPackage
	inPackage := false

	var depsText strings.Builder
	depBrackets := 0
	wheelBrackets := 0

	flush := func() {
		if inPackage {
			pkgs = append(pkgs, cur)
		}
		cur = uvPackage{}
		// A new table ends the package even if its dependency array never
		// closed. Only finishDeps may turn a complete array into edges.
		depsText.Reset()
		depBrackets = 0
		wheelBrackets = 0
	}

	finishDeps := func() {
		cur.deps = append(cur.deps, uvDependencyNames(depsText.String())...)
		depsText.Reset()
		depBrackets = 0
	}

	sc := bufio.NewScanner(bytes.NewReader(in.Content))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)

	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		raw := sc.Text()
		line := strings.TrimSpace(raw)

		switch {
		case line == "[[package]]":
			flush()
			inPackage = true

		case strings.HasPrefix(line, "["):
			flush()
			inPackage = false

		case depBrackets > 0:
			depsText.WriteString(raw)
			depsText.WriteByte('\n')
			depBrackets += uvNetBrackets(raw)
			if depBrackets <= 0 {
				finishDeps()
			}

		case inPackage:
			key, value, ok := uvTOMLAssignment(line)
			if wheelBrackets > 0 {
				// Only inline tables, separators and comments continue the
				// array. A package assignment means the closing ] was lost.
				if !ok || !uvBareKey(key) {
					cur.hashes = uvArtifactHashes(line, cur.hashes)
					wheelBrackets += uvNetBrackets(line)
					continue
				}
				wheelBrackets = 0
			}
			if !ok {
				continue
			}

			switch key {
			case "name":
				cur.name = tomlString(value)
			case "version":
				cur.version = tomlString(value)
			case "source":
				cur.registry = uvRegistrySource(value)
			case "sdist":
				if strings.HasPrefix(value, "{") {
					cur.hashes = uvArtifactHashes(value, cur.hashes)
				}
			case "wheels":
				if strings.HasPrefix(value, "[") {
					cur.hashes = uvArtifactHashes(value, cur.hashes)
					wheelBrackets = uvNetBrackets(value)
				}
			case "dependencies":
				// value begins with '['; a single-line array closes immediately, otherwise accumulate.
				depsText.Reset()
				depsText.WriteString(value)
				depsText.WriteByte('\n')
				depBrackets = uvNetBrackets(value)
				if depBrackets <= 0 {
					finishDeps()
				}
			}
		}
	}
	flush()

	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan uv.lock: %w", err)
	}

	// Pass 2: index emitted components by name, then emit components + resolved edges. A name mapping to more
	// than one emitted version is ambiguous (universal lock) and resolves to NO edge, never a guessed target.
	purlOf := func(name, version string) string { return "pkg:pypi/" + name + "@" + version }
	versionsOf := map[string][]string{}
	emitted := func(p uvPackage) (string, bool) {
		name := normalizePyPI(strings.TrimSpace(p.name))
		version := strings.TrimSpace(p.version)
		if !p.registry || name == "" || !sbom.IsResolvedVersion(version) {
			return "", false
		}
		return name, true
	}
	for _, p := range pkgs {
		if name, ok := emitted(p); ok {
			versionsOf[name] = append(versionsOf[name], strings.TrimSpace(p.version))
		}
	}

	// Two registries can supply one PURL. Intersect their files before
	// componentSet drops duplicate entries, retaining every shared digest
	// for comparison with other lockfiles.
	checksums := map[string]LockChecksums{}
	set := newComponentSet()
	var deps []sbom.Dependency
	for _, p := range pkgs {
		name, ok := emitted(p)
		if !ok {
			continue
		}
		version := strings.TrimSpace(p.version)
		ref := purlOf(name, version)
		if len(p.hashes) > 0 {
			if checksums[ref] == nil {
				checksums[ref] = LockChecksums{}
			}
			checksums[ref].Add(pyHashChecksums(p.hashes))
		}
		set.add(sbom.Component{Name: name, Version: version, PURL: ref, Location: in.Path, Scope: scope})

		seen := map[string]bool{ref: true} // drop self-edges + duplicate targets
		var on []string
		for _, d := range p.deps {
			dn := normalizePyPI(strings.TrimSpace(d))
			vs := versionsOf[dn]
			if len(vs) != 1 {
				continue // not an emitted component, or an ambiguous duplicate name – no edge
			}
			if t := purlOf(dn, vs[0]); !seen[t] {
				seen[t] = true
				on = append(on, t)
			}
		}
		if len(on) > 0 {
			deps = append(deps, sbom.Dependency{Ref: ref, DependsOn: on, Scope: scope})
		}
	}

	comps := set.components()
	for i := range comps {
		c := &comps[i]
		sums := checksums[c.PURL]
		for _, alg := range slices.Sorted(maps.Keys(sums)) {
			if len(sums[alg]) == 0 {
				in.ChecksumConflicts.record(c.PURL, alg)
			}
			for _, digest := range sums[alg] {
				c.Checksums = append(c.Checksums, sbom.Checksum{Algorithm: alg, Value: digest})
			}
		}
	}
	sort.Slice(comps, func(i, j int) bool {
		return comps[i].PURL < comps[j].PURL
	})
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })

	return comps, deps, nil
}
