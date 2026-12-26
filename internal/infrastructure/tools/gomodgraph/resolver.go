// Package gomodgraph projects Go's offline module selection and requirements onto an SBOM.
package gomodgraph

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/toolrunner"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gosum"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Resolver runs Go metadata commands only. Neither command loads or builds target packages.
type Resolver struct {
	bin    string
	runner ports.ToolRunner
}

// New returns a resolver using the given go binary (defaults to "go" in PATH).
func New(bin string) *Resolver {
	if strings.TrimSpace(bin) == "" {
		bin = "go"
	}
	return &Resolver{bin: bin}
}

// WithRunner confines both commands to the same read-only module directory.
func (r *Resolver) WithRunner(runner ports.ToolRunner) *Resolver { r.runner = runner; return r }

var _ ports.DependencyGraphResolver = (*Resolver)(nil)

const goPURL = "pkg:golang/"

// ResolveEdges commits the selection and graph together. If either command fails, the
// manifest inventory remains usable and the outcome differs from a verified empty graph.
func (r *Resolver) ResolveEdges(ctx context.Context, dir string, doc *sbom.SBOM) (int, error) {
	if doc == nil || doc.GoModuleGraph == "" && !slices.ContainsFunc(doc.Components, func(c sbom.Component) bool { return strings.HasPrefix(c.PURL, goPURL) }) {
		return 0, nil
	}
	// Never let go search a parent of the target for a module.
	if info, err := os.Lstat(filepath.Join(dir, "go.mod")); err != nil || !info.Mode().IsRegular() {
		if doc.GoModuleGraph == "" && errors.Is(err, os.ErrNotExist) {
			return 0, nil // a Go binary or vendored component is not a module root
		}
		doc.GoModuleGraph = sbom.GoGraphIncomplete
		return 0, errors.New("root go.mod unavailable")
	}
	doc.GoModuleGraph = sbom.GoGraphIncomplete
	selected, edges, err := r.selection(ctx, dir)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			doc.GoModuleGraph = sbom.GoGraphUnavailable
		}
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	addSelected(doc, dir, selected)
	doc.GoModuleGraph = sbom.GoGraphComplete
	return mergeEdges(doc, edges), nil
}

type selectedModule struct {
	version        string
	replaced       bool
	replacePath    string
	replaceVersion string
}

// Each parent must match the selected release exactly. Each child version is
// a minimum, so only its path identifies the module in the selected build list.
// Tab delimiters keep a replace path with spaces in one field while an
// unreplaced line has no tabs at all.
func (r *Resolver) selection(ctx context.Context, dir string) (map[string]selectedModule, map[string]map[string]string, error) {
	list, err := r.run(ctx, dir, "list", "-m", "-mod=readonly", "-f", "{{.Path}} {{.Version}}{{if .Replace}}\t{{.Replace.Path}}\t{{.Replace.Version}}{{end}}", "all")
	if err != nil {
		return nil, nil, fmt.Errorf("go list -m: %w", err)
	}
	selected := make(map[string]selectedModule)
	var root string
	for line := range strings.Lines(string(list)) {
		parts := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if len(parts) != 1 && len(parts) != 3 {
			return nil, nil, errors.New("invalid Go build list")
		}
		fields := strings.Fields(parts[0])
		if len(parts) == 1 {
			if root == "" && len(fields) == 1 {
				root = fields[0]
				continue
			}
			if root == "" || len(fields) != 2 || fields[0] == root || !strings.HasPrefix(fields[1], "v") {
				return nil, nil, errors.New("invalid Go build list")
			}
			if _, duplicate := selected[fields[0]]; duplicate {
				return nil, nil, errors.New("invalid Go build list")
			}
			selected[fields[0]] = selectedModule{version: fields[1]}
			continue
		}
		replacePath, replaceVersion := parts[1], parts[2]
		if replacePath == "" || replaceVersion != "" && !strings.HasPrefix(replaceVersion, "v") {
			return nil, nil, errors.New("invalid Go build list")
		}
		if root == "" || len(fields) != 2 || fields[0] == root || !strings.HasPrefix(fields[1], "v") {
			return nil, nil, errors.New("invalid Go build list")
		}
		if _, duplicate := selected[fields[0]]; duplicate {
			return nil, nil, errors.New("invalid Go build list")
		}
		selected[fields[0]] = selectedModule{version: fields[1], replaced: true, replacePath: replacePath, replaceVersion: replaceVersion}
	}
	if root == "" {
		return nil, nil, errors.New("missing Go build list")
	}
	graph, err := r.run(ctx, dir, "mod", "graph")
	if err != nil {
		return nil, nil, fmt.Errorf("go mod graph: %w", err)
	}
	edges := make(map[string]map[string]string)
	for line := range strings.Lines(string(graph)) {
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, nil, errors.New("invalid Go requirement graph")
		}
		parent, pv, _ := strings.Cut(f[0], "@")
		child, minimum, _ := strings.Cut(f[1], "@")
		parentSelected, parentOK := selected[parent]
		childSelected, childOK := selected[child]
		if (pv == "" && f[0] != root) || minimum == "" || parent == "" || child == "" {
			return nil, nil, errors.New("invalid Go requirement")
		}
		if pv == "" || !parentOK || parentSelected.version != pv || !childOK || parent == child {
			continue
		}
		from, to := goPURL+f[0], goPURL+child+"@"+childSelected.version
		if edges[from] == nil {
			edges[from] = make(map[string]string)
		}
		edges[from][to] = minimum
	}
	return selected, edges, nil
}

func selectedContentSum(sums map[string]string, work gosum.Replacements, name string, sel selectedModule) (h1, contentModule string) {
	// Selection runs with GOWORK=off. Apply workspace overrides only to the
	// checksum, using the selected version even when the minimum was raised.
	if _, ok := work.Match(name, sel.version); ok {
		return gosum.Lookup(sums, work, name, sel.version)
	}
	if !sel.replaced {
		return sums[name+"@"+sel.version], ""
	}
	if sel.replaceVersion == "" {
		return "", ""
	}
	h1 = sums[sel.replacePath+"@"+sel.replaceVersion]
	if h1 == "" {
		return "", ""
	}
	if sel.replacePath == name && sel.replaceVersion == sel.version {
		return h1, ""
	}
	return h1, sel.replacePath + "@" + sel.replaceVersion
}

func addSelected(doc *sbom.SBOM, dir string, selected map[string]selectedModule) {
	manifest := filepath.Join(dir, "go.mod")
	sums := recordedSums(dir)
	var work gosum.Replacements
	workPath := filepath.Join(dir, "go.work")
	if data, ok := readRegular(workPath); ok {
		members, _, err := gosum.ParseWorkspace(data, dir)
		if err != nil {
			sums = nil
		} else {
			work = members["."]
		}
	} else if _, err := os.Lstat(workPath); !os.IsNotExist(err) {
		sums = nil
	}
	have := make(map[string]int, len(selected))
	components := doc.Components[:0]
	for i := range doc.Components {
		c := &doc.Components[i]
		token, goModule := strings.CutPrefix(c.PURL, goPURL)
		name, version, _ := strings.Cut(token, "@")
		sel, ok := selected[name]
		resolved := sel.version
		declared := c.GoModule != nil && c.GoModule.Requirement != "" && filepath.Clean(c.Location) == manifest
		if goModule && ok && resolved != "" && (version == resolved || declared) {
			var facts sbom.GoModule
			if declared {
				facts = *c.GoModule
			}
			facts.Selected = true
			// The checksum and effective module follow the selected version. A declared minimum's checksum
			// describes an older release, so a raised requirement never keeps it or a stale replacement.
			facts.ContentH1, facts.ContentModule = selectedContentSum(sums, work, name, sel)
			c.GoModule = &facts
			if version != resolved {
				c.Version, c.PURL = resolved, goPURL+name+"@"+resolved
			}
			// A raised root requirement can coincide with an already cataloged nested release.
			if prev, exists := have[name]; exists {
				if declared {
					components[prev] = *c
				}
				continue
			}
			have[name] = len(components)
		}
		components = append(components, *c)
	}
	doc.Components = components
	for _, name := range slices.Sorted(maps.Keys(selected)) {
		if _, ok := have[name]; ok {
			continue
		}
		sel := selected[name]
		version := sel.version
		h1, contentModule := selectedContentSum(sums, work, name, sel)
		c := sbom.Component{Name: name, Version: version, PURL: goPURL + name + "@" + version, Scope: sbom.ScopeUnknown, GoModule: &sbom.GoModule{Selected: true, ContentH1: h1, ContentModule: contentModule}}
		c.Supplier, c.SupplierSource = sbom.SupplierWithSource("", c.PURL)
		doc.Components = append(doc.Components, c)
	}
}

// maxSumBytes bounds the root go.sum read. Real files are well under a megabyte.
const maxSumBytes = 64 << 20

// recordedSums reads the root module's go.sum. The read is best effort: a missing, irregular or oversized
// file leaves every checksum unknown and never affects the graph.
func recordedSums(dir string) map[string]string {
	if data, ok := readRegular(filepath.Join(dir, "go.sum")); ok {
		return gosum.ContentSums(data)
	}
	return nil
}

// readRegular reads a regular file under the size cap and never follows a symlink.
func readRegular(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSumBytes {
		return nil, false
	}
	data, err := os.ReadFile(path) // #nosec G304 -- fixed basename under the scanned module root, regular and size-capped
	return data, err == nil
}

// Preserve existing dependency rows and add each selected pair only once.
func mergeEdges(doc *sbom.SBOM, edges map[string]map[string]string) int {
	idx := make(map[string]int)
	for i, d := range doc.Dependencies {
		if d.Scope == "" && !d.Optional {
			idx[d.Ref] = i
		}
	}
	added := 0
	for _, ref := range slices.Sorted(maps.Keys(edges)) {
		i, ok := idx[ref]
		if !ok {
			i = len(doc.Dependencies)
			doc.Dependencies = append(doc.Dependencies, sbom.Dependency{Ref: ref})
		}
		d := &doc.Dependencies[i]
		if d.RequestedRanges == nil {
			d.RequestedRanges = make(map[string]string)
		}
		existing := make(map[string]bool, len(d.DependsOn))
		for _, to := range d.DependsOn {
			existing[to] = true
		}
		for _, to := range slices.Sorted(maps.Keys(edges[ref])) {
			if !existing[to] {
				d.DependsOn = append(d.DependsOn, to)
				added++
			}
			d.RequestedRanges[to] = edges[ref][to]
		}
	}
	return added
}

func (r *Resolver) run(ctx context.Context, dir string, command ...string) ([]byte, error) {
	// GONOPROXY can bypass GOPROXY for private modules. Ignore user flags and
	// enclosing workspaces, and prevent both VCS lookups and toolchain switches.
	// GOEXPERIMENT and GO111MODULE are pinned because an ambient value fails the
	// command outright (an unknown experiment exits 2, module mode off exits 1).
	// go also validates GOFIPS140 and the architecture levels at startup, even for
	// metadata commands that never build, so those are cleared to their defaults.
	// These entries come after os.Environ, and exec keeps the last value per key.
	env := []string{"GOPROXY=off", "GONOPROXY=none", "GOSUMDB=off", "GOVCS=*:off", "GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off", "GOFLAGS=", "GOTELEMETRY=off", "GOEXPERIMENT=", "GO111MODULE=on",
		"GOFIPS140=", "GO386=", "GOAMD64=", "GOARM=", "GOARM64=", "GOMIPS=", "GOMIPS64=", "GOPPC64=", "GORISCV64=", "GOWASM="}
	runner := r.runner
	if runner == nil {
		runner = toolrunner.NewExecRunner(0, 0)
		env = append(os.Environ(), env...)
	}
	res, err := runner.Run(ctx, ports.ToolSpec{Name: r.bin, Args: append([]string{"-C", dir}, command...), ReadOnlyPaths: []string{dir}, Env: env})
	if err != nil {
		return nil, fmt.Errorf("run Go metadata command: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("offline metadata unavailable (exit %d)", res.ExitCode)
	}
	if res.Truncated || res.TimedOut {
		return nil, errors.New("incomplete Go metadata output")
	}
	return res.Stdout, nil
}
