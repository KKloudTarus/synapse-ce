package ownsbom

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Dart is the owned Dart/Flutter parser: it reads pubspec.lock – the resolved package set –
// into pub components. pubspec.lock is YAML; under the `packages:` map each indent-2 key is a package whose
// indent-4 fields include `version:` and `dependency:` ("direct dev" ⇒ development scope, else production).
// The nested description records the hosted registry or Git checkout selected by the resolver.
//
// pubspec.lock records NO inter-package edges (only a per-package `dependency:` direct/transitive flag), so
// the resolved transitive tree is not recoverable from the lockfile alone. The strongest sound edges come
// from the companion pubspec.yaml (`in.Dir`): the project root and its declared direct `dependencies:` /
// `dev_dependencies:` (with ranges). Those root→direct edges are emitted when the companion is present;
// transitive edges are deliberately NOT synthesized (documented limitation, EPIC #1034 no-fabrication bar).
type Dart struct{}

// Ecosystem identifies this parser's package ecosystem.
func (Dart) Ecosystem() string { return "pub" }

// Markers are the lockfile basenames Dart claims.
func (Dart) Markers() []string { return []string{"pubspec.lock"} }

// Parse extracts the resolved pub packages from the `packages:` map. Each indent-2 `name:` key starts a
// package; its indent-4 `version:`/`dependency:` fields set the version + scope. A new top-level section
// (indent 0, e.g. `sdks:`) ends the packages block. Sorted by PURL for determinism.
func (Dart) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	baseScope := in.PathScope()
	set := newComponentSet()

	inPackages, inDescription := false, false
	var name, version, source string
	var description dartDescription
	dev := false
	flush := func() {
		// SDK and local path dependencies are not external Pub packages.
		if name != "" && version != "" && (source == "" || source == "hosted" || source == "git") {
			scope := baseScope
			if dev {
				scope = sbom.ScopeDevelopment
			}
			purl := "pkg:pub/" + name + "@" + version + description.qualifiers(source)
			comp := sbom.Component{Name: name, Version: version, PURL: purl, Location: in.Path, Scope: scope}
			if source == "hosted" { // only a hosted package declares a package digest
				comp.Checksums = description.checksums()
			}
			set.add(comp)
		}
		name, version, source, dev = "", "", "", false
		description, inDescription = dartDescription{}, false
	}

	sc := bufio.NewScanner(bytes.NewReader(in.Content))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(stripYAMLComment(raw))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		switch {
		case indent == 0: // a new top-level section ends the packages block (and any in-progress package)
			flush()
			inPackages = trimmed == "packages:"
		case inPackages && indent == 2 && strings.HasSuffix(trimmed, ":"):
			flush() // a new package key
			name = strings.TrimSuffix(trimmed, ":")
		case inPackages && indent == 4 && name != "":
			inDescription = trimmed == "description:"
			if v, ok := yamlScalar(trimmed, "version:"); ok {
				version = v
			} else if d, ok := yamlScalar(trimmed, "dependency:"); ok {
				dev = strings.Contains(d, "dev") // "direct dev" ⇒ dev; "direct main"/"transitive" ⇒ prod
			} else if s, ok := yamlScalar(trimmed, "source:"); ok {
				source = s
			}
		case inDescription && indent == 6:
			if v, ok := yamlScalar(trimmed, "url:"); ok {
				description.url = v
			} else if v, ok := yamlScalar(trimmed, "resolved-ref:"); ok {
				description.revision = lockedRevision(v)
			} else if v, ok := yamlScalar(trimmed, "path:"); ok {
				description.path = strings.TrimSuffix(v, "/")
			} else if v, ok := yamlScalar(trimmed, "sha256:"); ok {
				description.sha256 = v
			}
		}
	}
	flush() // the final package
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan pubspec.lock: %w", err)
	}
	comps := set.components()
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })

	// Edges: root→direct from the companion pubspec.yaml. Only edges whose target is a resolved lock package
	// are kept (an SDK pseudo-dep like `flutter` is not a pub.dev component and is skipped).
	lockIndex := map[string]string{} // package name → PURL, from the resolved lock components above
	for _, c := range comps {
		lockIndex[c.Name] = c.PURL
	}
	deps := dartRootEdges(in.Dir, lockIndex, baseScope)
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}

// dartDescription is the nested description of one lockfile package. A lockfile lists a package's fields in
// alphabetical order, so `description:` comes before `source:` and `version:`: what is read here is held until
// the record ends and used only once the source is known. Flush replaces it with a zero value, so nothing a
// record declared reaches the next one.
type dartDescription struct {
	url, revision, path, sha256 string
}

// dartSHA256Bytes is the size of a SHA-256 digest.
const dartSHA256Bytes = 32

// checksums returns the SHA-256 a hosted description declares, as lowercase hex. pub writes it as 64
// hexadecimal characters, quoted or not. A missing, short, long or non-hex value gives no checksum. It is what
// the lockfile declares and is not checked against the package archive.
func (d dartDescription) checksums() []sbom.Checksum {
	raw, err := hex.DecodeString(d.sha256)
	if err != nil || len(raw) != dartSHA256Bytes {
		return nil
	}
	return []sbom.Checksum{{Algorithm: "SHA256", Value: hex.EncodeToString(raw)}}
}

func (d dartDescription) qualifiers(source string) string {
	switch source {
	case "hosted":
		u := lockOrigin(d.url, false)
		if u != nil && (u.Path != "" || (u.Host != "pub.dev" && u.Host != "pub.dartlang.org")) {
			return "?hosted_url=" + url.QueryEscape(u.String())
		}
	case "git":
		u := lockOrigin(d.url, true)
		if u == nil {
			// Keep the source distinct from pub.dev even if no remote URL can be shared.
			if d.revision != "" {
				return "?revision=" + d.revision + "&source=git"
			}
			return "?source=git"
		}
		vcs := u.String()
		if d.revision != "" {
			vcs += "@" + d.revision
		}
		if validGitPath(d.path) {
			vcs += "#" + d.path
		}
		return "?vcs_url=" + url.QueryEscape(vcs)
	}
	return ""
}

// A source mapping can contain local paths or private URL fields. Retain only version constraints.
var dartConstraint = regexp.MustCompile(`^(any|[<>=^ 0-9]*[0-9][0-9A-Za-z.+<>= -]*)$`)

// dartRootEdges reads the companion pubspec.yaml and returns root→direct-dependency edges. The project root
// is a SYNTHETIC graph node (not added as a component): sbom.IsDirect deliberately treats a non-component
// dependent as a project root, so a direct dependency stays direct. It returns no edges when the manifest is
// absent, unnamed, or names no resolvable direct dependency (never fabricating a root or an edge).
func dartRootEdges(dir string, lockIndex map[string]string, baseScope string) []sbom.Dependency {
	if dir == "" {
		return nil
	}
	content, ok := readManifestFile(filepath.Join(dir, "pubspec.yaml"))
	if !ok {
		return nil
	}
	var projName, projVersion string
	section := "" // "dependencies" | "dev_dependencies" | ""
	prodByTarget, devByTarget := map[string]string{}, map[string]string{}
	prodSeen, devSeen := map[string]bool{}, map[string]bool{}
	var prod, dev []string
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(stripInlineComment(raw))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent == 0 {
			section = ""
			if n, ok := yamlScalar(trimmed, "name:"); ok {
				projName = n
			} else if v, ok := yamlScalar(trimmed, "version:"); ok {
				projVersion = v
			} else if trimmed == "dependencies:" {
				section = "dependencies"
			} else if trimmed == "dev_dependencies:" {
				section = "dev_dependencies"
			}
			continue
		}
		if section == "" || indent != 2 || !strings.Contains(trimmed, ":") {
			continue // only indent-2 `name: constraint` (or `name:` map) entries under a deps section
		}
		kv := strings.SplitN(trimmed, ":", 2)
		key := strings.TrimSpace(kv[0])
		rng := strings.Trim(strings.TrimSpace(kv[1]), `"'`) // "" when the value is a nested map (sdk/git dep)
		if !dartConstraint.MatchString(rng) {
			rng = ""
		}
		t, resolved := lockIndex[key]
		if !resolved {
			continue // an unresolved dep (sdk pseudo, path/git, or absent from the lock) is not a sound edge
		}
		if section == "dependencies" {
			if !prodSeen[t] {
				prodSeen[t] = true
				prod = append(prod, t)
			}
			if rng != "" && prodByTarget[t] == "" {
				prodByTarget[t] = rng
			}
		} else {
			if !devSeen[t] {
				devSeen[t] = true
				dev = append(dev, t)
			}
			if rng != "" && devByTarget[t] == "" {
				devByTarget[t] = rng
			}
		}
	}
	if projName == "" || (len(prod) == 0 && len(dev) == 0) {
		return nil // no named root, or nothing resolvable to depend on
	}
	root := "pkg:pub/" + projName
	if projVersion != "" {
		root += "@" + projVersion
	}
	var edges []sbom.Dependency
	if len(prod) > 0 {
		sort.Strings(prod)
		edges = append(edges, sbom.Dependency{Ref: root, ProjectRoot: true, DependsOn: prod, Scope: baseScope, RequestedRanges: rangesFor(prod, prodByTarget)})
	}
	if len(dev) > 0 {
		filteredDev := dev[:0]
		for _, target := range dev {
			if !prodSeen[target] {
				filteredDev = append(filteredDev, target)
			}
		}
		if len(filteredDev) > 0 {
			sort.Strings(filteredDev)
			edges = append(edges, sbom.Dependency{Ref: root, ProjectRoot: true, DependsOn: filteredDev, Scope: sbom.ScopeDevelopment, RequestedRanges: rangesFor(filteredDev, devByTarget)})
		}
	}
	return edges
}

// yamlScalar extracts a scalar value for a `key:` line (e.g. `version: "0.13.5"` → `0.13.5`), stripping
// surrounding quotes. ok=false when the line is not that key.
func yamlScalar(line, key string) (string, bool) {
	if !strings.HasPrefix(line, key) {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(line[len(key):]), `"'`), true
}
