package ownsbom

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Yarn resolves classic and Berry descriptors against the lockfile. A Berry
// locator names the installed package even when the first descriptor is an alias.
type Yarn struct{}

// Ecosystem identifies this parser's package ecosystem (Yarn resolves npm packages).
func (Yarn) Ecosystem() string { return "npm" }

// Markers are the lockfile basenames Yarn claims.
func (Yarn) Markers() []string { return []string{"yarn.lock"} }

// yarnEntry is one lock entry collected in pass 1: its resolved name+version, the descriptors its key line
// claims (for edge resolution), and the direct deps from its dependencies/optionalDependencies blocks.
type yarnEntry struct {
	name, version, locator, ref string
	optional                    map[string]bool
	integrity                   string    // the `integrity` Subresource Integrity value (Yarn v1), when present
	descriptors                 []string  // full `name@range` specs from the key line(s)
	deps                        []yarnDep // direct deps with per-edge optionality
}

type yarnDep struct {
	name, rng string
	optional  bool
}

// Parse extracts the resolved packages + dependency edges from a yarn.lock.
func (Yarn) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil { // honor cancellation before the companion read
		return nil, nil, err
	}
	manifest := yarnManifest(in.Dir)
	scope := in.PathScope()
	entries, err := readYarnEntries(ctx, in.Content)
	if err != nil {
		return nil, nil, err
	}
	set := newComponentSet()
	index := make(yarnIndex)
	for _, e := range entries {
		if e.version == "" || e.name == "" {
			continue
		}
		e.ref = lockedNPMPURL(e.name, e.version)
		componentScope := sbom.ScopeDevelopment
		for _, descriptor := range e.descriptors {
			index.claim(descriptor, e)
			if _, dev := manifest.DevDependencies[lockedNPMName(descriptor)]; !dev {
				componentScope = scope
			}
		}
		if e.locator != "" {
			index.claim(e.locator, e)
		}
		set.add(sbom.Component{Name: e.name, Version: e.version, PURL: e.ref, Location: in.Path, Scope: componentScope, Checksums: parseSubresourceIntegrity(e.integrity)})
	}

	var links lockedLinks
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if e.ref == "" {
			continue
		}
		for _, d := range e.deps {
			to := index.resolve(e, d, manifest.Resolutions)
			kind := lockedOrdinary
			if d.optional || e.optional[d.name] {
				kind = lockedOptional
			}
			links.add(e.ref, to, d.rng, kind)
		}
	}
	comps := set.components()
	slices.SortFunc(comps, func(a, b sbom.Component) int { return cmp.Compare(a.PURL, b.PURL) })
	return comps, links.dependencies(ctx, "yarn.lock", scope), nil
}

type yarnIndex map[string]*yarnEntry

// A descriptor claimed by distinct locators is ambiguous even if both would
// project to the same PURL. Keep that key blocked regardless of record order.
func (index yarnIndex) claim(key string, e *yarnEntry) {
	if previous, ok := index[key]; ok && (previous == nil || previous.locator != e.locator || previous.ref != e.ref) {
		index[key] = nil
		return
	}
	index[key] = e
}

// A parent-specific resolution can replace a descriptor another parent
// still uses. A global resolution supplies a missing descriptor. Neither can
// create a link without a corresponding locked record.
func (index yarnIndex) resolve(parent *yarnEntry, d yarnDep, resolutions map[string]string) string {
	target, found := index[d.name+"@"+d.rng]
	if len(resolutions) > 0 && strings.HasPrefix(d.rng, "npm:") {
		override := resolutions[parent.name+"/"+d.name]
		if override == "" && !found {
			override = resolutions[d.name]
		}
		if override != "" {
			target = index[d.name+"@npm:"+strings.TrimPrefix(override, "npm:")]
		}
	}
	if target == nil {
		return ""
	}
	return target.ref
}

func readYarnEntries(ctx context.Context, content []byte) ([]*yarnEntry, error) {
	var entries []*yarnEntry
	var cur *yarnEntry
	var section, metaName string
	var fieldIndent int
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !indented(raw) {
			cur, section, metaName, fieldIndent = nil, "", "", 0
			if strings.HasSuffix(line, ":") && !strings.Contains(line, "@workspace:") {
				if descs, name := yarnDescriptors(line); name != "" {
					cur = &yarnEntry{name: name, descriptors: descs}
					entries = append(entries, cur)
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		indent := leadingIndent(raw)
		if fieldIndent == 0 {
			fieldIndent = indent
		}
		if indent > fieldIndent {
			switch section {
			case "dependencies:", "optionalDependencies:":
				if d, ok := parseYarnDep(line); ok {
					d.optional = section == "optionalDependencies:"
					cur.deps = append(cur.deps, d)
				}
			case "dependenciesMeta:":
				if key, ok := strings.CutSuffix(line, ":"); ok {
					metaName = strings.Trim(key, `"`)
				} else if metaName != "" && line == "optional: true" {
					if cur.optional == nil {
						cur.optional = make(map[string]bool)
					}
					cur.optional[metaName] = true
				}
			}
			continue
		}
		section, metaName = line, ""
		switch {
		case strings.HasPrefix(line, "version ") || strings.HasPrefix(line, "version:"):
			cur.version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "version")), `:" `)
		case strings.HasPrefix(line, "resolution:"):
			cur.locator = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "resolution:")), `"`)
			cur.name = lockedNPMName(cur.locator)
			if strings.Contains(cur.locator, "@workspace:") {
				cur.name = ""
			}
		case strings.HasPrefix(line, "integrity "):
			cur.integrity = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "integrity")), `:" `)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan yarn.lock: %w", err)
	}
	return entries, nil
}

// indented reports whether a raw line begins with whitespace (a field within a yarn.lock entry, vs a
// top-level key line).
func indented(raw string) bool {
	return strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
}

// leadingIndent counts a line's leading whitespace (space OR tab) to tell a dependencies: block member
// (more indented) from a sibling entry field. It counts tabs as well as spaces so it agrees with indented()
// – yarn.lock is 2-space by spec, but a tab-indented file must not silently lose every edge.
func leadingIndent(raw string) int {
	n := 0
	for n < len(raw) && (raw[n] == ' ' || raw[n] == '\t') {
		n++
	}
	return n
}

// yarnDescriptors splits a yarn.lock key line into its full `name@range` descriptors (comma-separated,
// quote-trimmed) and returns them plus the entry's package name (from the first descriptor). A key with no
// real spec (e.g. __metadata) returns ("", nil).
func yarnDescriptors(keyLine string) ([]string, string) {
	key := strings.TrimSuffix(strings.TrimSpace(keyLine), ":")
	var descs []string
	for _, part := range strings.Split(key, ",") {
		if d := strings.Trim(strings.TrimSpace(part), `"`); d != "" {
			descs = append(descs, d)
		}
	}
	if len(descs) == 0 {
		return nil, ""
	}
	name := lockedNPMName(descs[0])
	if target, ok := strings.CutPrefix(descs[0], name+"@npm:"); ok {
		if real := lockedNPMName(target); real != "" {
			name = real // Yarn Classic can encode the target only in the alias descriptor.
		}
	}
	return descs, name
}

// parseYarnDep parses one dependencies:-block line into a (name, range) pair. It handles both the Yarn v1
// `name "range"` / `"@scope/n" "range"` (space-separated) and the Berry `name: "range"` / `"@scope/n":
// "range"` (colon-separated) forms; the name may be quoted (scoped packages) and the range is unquoted.
func parseYarnDep(line string) (yarnDep, bool) {
	var name, rest string
	if strings.HasPrefix(line, `"`) {
		end := strings.IndexByte(line[1:], '"')
		if end < 0 {
			return yarnDep{}, false
		}
		name, rest = line[1:1+end], line[1+end+1:]
	} else {
		i := strings.IndexAny(line, " :")
		if i < 0 {
			return yarnDep{}, false
		}
		name, rest = line[:i], line[i:]
	}
	rng := strings.Trim(strings.TrimLeft(rest, ": "), `"`)
	name = strings.TrimSpace(name)
	if name == "" || rng == "" {
		return yarnDep{}, false
	}
	return yarnDep{name: name, rng: rng}, true
}

type yarnPackageJSON struct {
	DevDependencies map[string]json.RawMessage `json:"devDependencies"`
	Resolutions     map[string]string          `json:"resolutions"`
}

func yarnManifest(dir string) yarnPackageJSON {
	var manifest yarnPackageJSON
	if dir != "" {
		content, ok := readManifestFile(filepath.Join(dir, "package.json"))
		if ok && json.Unmarshal(content, &manifest) != nil {
			return yarnPackageJSON{}
		}
	}
	return manifest
}
