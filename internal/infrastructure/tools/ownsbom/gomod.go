package ownsbom

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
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

// Cache each go.work once per walk, even when many modules share it.
type goWorkspaces map[string]goWorkspace

type goWorkspace struct {
	members  map[string]gosum.Replacements
	unknown  bool
	absolute bool
}

func (in ParseInput) workspaceReplacements() (gosum.Replacements, bool) {
	dir, root := filepath.Clean(in.Dir), filepath.Clean(in.Root)
	for {
		work, seen := in.goWork[dir]
		if !seen {
			path := filepath.Join(dir, "go.work")
			if _, err := os.Lstat(path); err == nil {
				if data, ok := readManifestFile(path); ok {
					work.members, work.absolute, err = gosum.ParseWorkspace(data, dir)
					work.unknown = err != nil
				} else {
					work.unknown = true
				}
			} else if !os.IsNotExist(err) {
				work.unknown = true
			}
			if in.goWork != nil {
				in.goWork[dir] = work
			}
		}
		if work.absolute && in.inputs != nil {
			in.inputs.unkeyed = true
		}
		if work.unknown {
			if in.inputs != nil {
				in.inputs.unkeyed = true
			}
			return nil, true
		}
		if work.members != nil {
			rel, _ := filepath.Rel(dir, in.Dir)
			return work.members[rel], false
		}
		if in.Root == "" || dir == root || !withinDir(root, dir) {
			return nil, false
		}
		dir = filepath.Dir(dir)
	}
}

// assignContentSums copies the module content checksum the companion go.sum records for each requirement's
// exact path and version, plus the effective module coordinate when a versioned replace directive supplied
// a different path or version. The match is exact on purpose: the go.mod minimum is what this manifest
// declares, and the graph resolver reassigns both facts for the version the build actually selects. A local
// or unresolved replacement, a missing or unreadable go.sum, and a version with only a "/go.mod" line leave
// them empty. Component identity stays the declared requirement. in.goContents collects the same facts for the
// registry, which reconciles them when several modules require the same version.
func assignContentSums(modules []sbom.Component, in ParseInput) {
	if len(modules) == 0 || in.Dir == "" {
		return
	}
	var sums map[string]string
	if data, ok := readManifestFile(filepath.Join(in.Dir, "go.sum")); ok {
		sums = gosum.ContentSums(data)
	}
	module := gosum.ParseReplacements(in.Content)
	work, unknown := in.workspaceReplacements()
	root := in.Path == filepath.Join(in.Root, "go.mod")
	for i := range modules {
		m := &modules[i]
		replaced := module
		if _, ok := work.Match(m.Name, m.Version); ok {
			replaced = work
		}
		var source string
		if !unknown {
			m.GoModule.ContentH1, m.GoModule.ContentModule = gosum.Lookup(sums, replaced, m.Name, m.Version)
			source = replaced.Effective(m.Name, m.Version)
		}
		if sum, listed := sums[source]; listed && sum == "" {
			source = "" // go.sum contradicts itself
		}
		in.goContents.add(m.PURL, goContent{source: source, h1: m.GoModule.ContentH1, root: root})
	}
}

// goContent is the content that the go.mod files read so far record for one required module version.
type goContent struct {
	source  string // effective "<path>@<version>", empty when it is not known
	h1      string // recorded checksum of source, empty when no go.sum records it
	root    bool   // the root go.mod requires the version, so it alone decides
	unknown bool   // two modules disagree about the source or its checksum
}

// goContents maps the package URL of a required module version to its content. Nil records nothing.
type goContents map[string]goContent

// add reconciles what one go.mod records with the others. A module without a checksum does not contradict one
// that records it, but a module that takes the version from another source does, with or without a checksum.
func (g goContents) add(purl string, c goContent) {
	if g == nil {
		return
	}
	have, seen := g[purl]
	switch {
	case !seen || c.root:
		have = c
	case have.root:
	case have.source != c.source || have.h1 != "" && c.h1 != "" && have.h1 != c.h1:
		have.unknown = true
	case have.h1 == "":
		have.h1 = c.h1
	}
	g[purl] = have
}

// apply sets the reconciled content on c, a component of a go.mod requirement.
func (g goContents) apply(c *sbom.Component) {
	content := g[c.PURL]
	c.GoModule.ContentH1, c.GoModule.ContentModule = "", ""
	if content.unknown || content.h1 == "" {
		return
	}
	c.GoModule.ContentH1 = content.h1
	if content.source != c.Name+"@"+c.Version {
		c.GoModule.ContentModule = content.source
	}
}
