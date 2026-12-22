package ownsbom

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gosum"
)

// GoMod is the owned Go-ecosystem parser: it reads go.mod `require` directives – both the
// block form `require (…)` and the single-line `require <path> <version>` – into golang components,
// preserving the original version and `// indirect` marker. go.mod alone carries no full edge graph (that needs
// `go mod graph`), so this emits components only – the dependency graph + direct/
// transitive proof come later. Hand-parsed (no third-party module library) to keep the producer
// vendor-neutral and dependency-light.
type GoMod struct{}

// Ecosystem identifies this parser's package ecosystem.
func (GoMod) Ecosystem() string { return "go" }

// Markers are the manifest basenames GoMod claims.
func (GoMod) Markers() []string { return []string{"go.mod"} }

// Parse extracts the required modules from a go.mod file as golang components (PURL pkg:golang/path@ver),
// each scoped/located from the manifest path so background-vs-production ranking matches the Syft path.
func (GoMod) Parse(_ context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	// All modules declared in one go.mod share its on-disk location and derived scope (e.g. a go.mod under
	// examples/ or testdata/ is background); ClassifyScope handles the directory heuristics.
	scope := in.PathScope()
	var modules []sbom.Component
	inBlock := false
	sc := bufio.NewScanner(bytes.NewReader(in.Content))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "//"):
			continue
		case strings.HasPrefix(line, "require ("):
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case strings.HasPrefix(line, "require "): // single-line require
			modules = appendModule(modules, strings.TrimPrefix(line, "require "), in.Path, scope)
		case inBlock:
			modules = appendModule(modules, line, in.Path, scope)
			// module / go / toolchain / replace / exclude / retract lines fall through and are ignored here
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan go.mod: %w", err)
	}
	assignContentSums(modules, in)
	set := newComponentSet()
	for _, c := range modules {
		set.add(c)
	}
	return set.components(), nil, nil
}

// appendModule parses one `<path> <version> [// indirect]` requirement into a golang component carrying
// the manifest location + scope (the component set dedups by PURL afterwards).
func appendModule(modules []sbom.Component, line, location, scope string) []sbom.Component {
	requirement, comment, _ := strings.Cut(line, "//")
	f := strings.Fields(requirement)
	if len(f) < 2 {
		return modules
	}
	path, version := f[0], f[1]
	// go.mod module versions are canonical semver, always "v"-prefixed (incl. pseudo-versions +
	// +incompatible); this also filters any non-require line that slips through.
	if path == "" || !strings.HasPrefix(version, "v") {
		return modules
	}
	comment = strings.TrimSpace(comment)
	return append(modules, sbom.Component{
		Name: path, Version: version, PURL: "pkg:golang/" + path + "@" + version, Location: location, Scope: scope,
		GoModule: &sbom.GoModule{Requirement: version, Indirect: comment == "indirect" || strings.HasPrefix(comment, "indirect;")},
	})
}

// assignContentSums copies the module content checksum the companion go.sum records for each requirement's
// exact path and version, plus the effective module coordinate when a versioned replace directive supplied
// a different path or version. The match is exact on purpose: the go.mod minimum is what this manifest
// declares, and the graph resolver reassigns both facts for the version the build actually selects. A local
// or unresolved replacement, a missing or unreadable go.sum, and a version with only a "/go.mod" line leave
// them empty. Component identity stays the declared requirement.
func assignContentSums(modules []sbom.Component, in ParseInput) {
	if len(modules) == 0 || in.Dir == "" {
		return
	}
	data, ok := readManifestFile(filepath.Join(in.Dir, "go.sum"))
	if !ok {
		return
	}
	sums := gosum.ContentSums(data)
	replaced := gosum.ParseReplacements(in.Content)
	for i := range modules {
		modules[i].GoModule.ContentH1, modules[i].GoModule.ContentModule = gosum.Lookup(sums, replaced, modules[i].Name, modules[i].Version)
	}
}
