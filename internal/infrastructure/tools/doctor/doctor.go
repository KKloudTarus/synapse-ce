// Package doctor provides an offline, read-only preflight report for synapse-cli.
package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/secretscan"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	defaultMaxFiles   = 20000
	defaultMaxEntries = 100000
	defaultMaxDepth   = 64
	versionTimeout    = 2 * time.Second
)

// Status is a readiness value for one scan dimension.
type Status string

const (
	StatusFull        Status = "full"
	StatusPartial     Status = "partial"
	StatusUnavailable Status = "unavailable"
)

// Report is the structured doctor output.
type Report struct {
	Target     string               `json:"target"`
	Tools      []ToolProbe          `json:"tools"`
	Inventory  Inventory            `json:"inventory"`
	Dimensions []DimensionReadiness `json:"dimensions"`
}

// ToolProbe describes one optional toolchain dependency.
type ToolProbe struct {
	Name    string `json:"name"`
	Command string `json:"command,omitempty"`
	Found   bool   `json:"found"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`

	versionFailed   bool
	versionTimedOut bool
	repair          string // set when the synapse-ast sidecar was found but failed its check: what to do about it
}

// Inventory is the bounded target-tree inventory used to explain readiness.
type Inventory struct {
	Markers   []MarkerHit `json:"markers"`
	Languages []Language  `json:"languages"`
	Truncated bool        `json:"truncated"`
	// Unreadable lists the first paths doctor could not read, relative to the target, and
	// UnreadableTotal counts them all. Doctor skips them and reports what it could not search.
	Unreadable      []string `json:"unreadable,omitempty"`
	UnreadableTotal int      `json:"unreadable_total,omitempty"`
	helmInput       bool
	kustomizeInput  bool
	// The unreadable paths each in-process scanner reads: misconfig (render inputs), SAST, secrets and
	// code quality. Each scanner skips its own directory names, so one gap can matter to some and not others.
	unreadableSCA     pathGap
	unreadableRender  pathGap
	unreadableSAST    pathGap
	unreadableSecret  pathGap
	unreadableQuality pathGap
	// sourceTruncated is Truncated for the source tree alone, walked before build output: manifests and
	// languages there may be missing.
	sourceTruncated bool
	// renderTruncated reports that the walk stopped before reaching every directory the misconfig scanner
	// reads, so a render input may be missing. Running out of budget in build output the scanner skips,
	// such as target/, cannot hide a renderer requirement.
	renderTruncated bool
	// unreadBunLockfiles are the bun.lockb files no bun.lock covers, beside them or at a workspace root. They are not
	// markers: a marker is something the scan reads, and nothing but Bun reads this binary lockfile.
	unreadBunLockfiles []string
}

// MarkerHit is a recognized dependency marker in the target tree.
type MarkerHit struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	Kind      string `json:"kind"`
}

// Language is a lightweight source-language count.
type Language struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
}

// DimensionReadiness explains whether a scan dimension has enough local setup.
type DimensionReadiness struct {
	Dimension string `json:"dimension"`
	Status    Status `json:"status"`
	Reason    string `json:"reason"`
	NextStep  string `json:"next_step,omitempty"`
}

// Options allows tests to inject tool and sidecar discovery.
type Options struct {
	LookPath     func(string) (string, error)
	Version      func(context.Context, string, ...string) (string, error)
	SidecarPath  string
	CheckSidecar func(context.Context, string) error
	JavaHomePath string
	MaxFiles     int
	MaxEntries   int
	MaxDepth     int
}

// Probe builds an offline report for target. It never scans, installs tools, or uses the network.
func Probe(ctx context.Context, target string, opts Options) (Report, error) {
	if strings.TrimSpace(target) == "" {
		target = "."
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return Report{}, fmt.Errorf("doctor target: %w", err)
	}
	expected, err := os.Lstat(abs)
	if err != nil {
		return Report{}, fmt.Errorf("doctor target: %w", err)
	} else if !expected.IsDir() {
		return Report{}, fmt.Errorf("doctor target must be a directory: %s", abs)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return Report{}, fmt.Errorf("doctor target: %w", err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil {
		return Report{}, fmt.Errorf("doctor target: %w", err)
	}
	if !os.SameFile(expected, info) {
		return Report{}, errors.New("doctor target changed while opening it")
	}
	normalizeOptions(&opts)
	tools := probeTools(ctx, opts)
	inv, err := inventory(ctx, root, opts)
	if err != nil {
		return Report{}, err
	}
	return Report{
		Target:     abs,
		Tools:      tools,
		Inventory:  inv,
		Dimensions: readiness(inv, tools),
	}, nil
}

func normalizeOptions(opts *Options) {
	if opts.LookPath == nil {
		opts.LookPath = exec.LookPath
	}
	if opts.Version == nil {
		opts.Version = commandVersion
	}
	if opts.CheckSidecar == nil {
		opts.CheckSidecar = func(ctx context.Context, path string) error { return ast.New(path).Check(ctx) }
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = defaultMaxFiles
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = defaultMaxEntries
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = defaultMaxDepth
	}
	if opts.JavaHomePath == "" {
		opts.JavaHomePath = "/usr/libexec/java_home"
	}
}

type toolSpec struct {
	name    string
	command string
	args    []string
}

func probeTools(ctx context.Context, opts Options) []ToolProbe {
	specs := []toolSpec{
		{name: "npm", command: "npm", args: []string{"--version"}},
		{name: "composer", command: "composer", args: []string{"--version"}},
		{name: "bundle", command: "bundle", args: []string{"--version"}},
		{name: "poetry", command: "poetry", args: []string{"--version"}},
		{name: "mvn", command: "mvn", args: []string{"--version"}},
		{name: "gradle", command: "gradle", args: []string{"--version"}},
		{name: "java", command: "java", args: []string{"-version"}},
		{name: "javac", command: "javac", args: []string{"-version"}},
		{name: "helm", command: "helm", args: []string{"version", "--short"}},
		{name: "kustomize", command: "kustomize", args: []string{"version"}},
	}
	out := make([]ToolProbe, 0, len(specs)+2)
	for _, spec := range specs {
		out = append(out, probeCommand(ctx, opts, spec))
	}
	out = append(out, probeJDK(ctx, opts, out))
	out = append(out, probeSidecar(ctx, opts))
	return out
}

func probeCommand(ctx context.Context, opts Options, spec toolSpec) ToolProbe {
	p := ToolProbe{Name: spec.name, Command: spec.command}
	path, err := opts.LookPath(spec.command)
	if err != nil {
		p.Detail = "not found on PATH"
		return p
	}
	p.Found = true
	p.Path = path
	if len(spec.args) > 0 {
		if v, err := opts.Version(ctx, path, spec.args...); err == nil {
			p.Version = firstLine(v)
		} else if spec.name == "helm" || spec.name == "kustomize" {
			p.versionFailed = true
			p.Detail = "version command failed; repair or reinstall this renderer"
			if errors.Is(err, context.DeadlineExceeded) {
				p.versionTimedOut = true
				p.Detail = fmt.Sprintf("did not answer within %s; rerun doctor when the host is less busy", versionTimeout)
			}
		}
	}
	return p
}

func probeJDK(ctx context.Context, opts Options, tools []ToolProbe) ToolProbe {
	p := ToolProbe{Name: "jdk", Command: "java/javac"}
	if javac := toolByName(tools, "javac"); javac.Found {
		p.Found = true
		p.Path = javac.Path
		p.Version = javac.Version
		p.Detail = "javac found on PATH"
		return p
	}
	if java := toolByName(tools, "java"); java.Found {
		p.Found = true
		p.Path = java.Path
		p.Version = java.Version
		p.Detail = "java found on PATH"
		return p
	}
	javaHome := opts.JavaHomePath
	if fi, err := os.Stat(javaHome); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
		if v, err := opts.Version(ctx, javaHome); err == nil && strings.TrimSpace(v) != "" {
			p.Found = true
			p.Path = strings.TrimSpace(v)
			p.Detail = "resolved by /usr/libexec/java_home"
			return p
		}
	}
	p.Detail = "no java, javac, or /usr/libexec/java_home result found"
	return p
}

func probeSidecar(ctx context.Context, opts Options) ToolProbe {
	candidate := strings.TrimSpace(opts.SidecarPath)
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv("SYNAPSE_AST_BIN"))
	}
	if candidate == "" {
		candidate = ast.ResolveSidecar()
	}
	p := ToolProbe{Name: "synapse-ast", Command: candidate}
	if candidate == "" {
		p.Detail = "no sidecar candidate"
		return p
	}
	if strings.ContainsRune(candidate, os.PathSeparator) {
		if fi, err := os.Stat(candidate); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return checkedSidecar(ctx, opts, p, candidate)
		}
		p.Detail = "sidecar candidate is not executable"
		return p
	}
	path, err := opts.LookPath(candidate)
	if err != nil {
		p.Detail = "not found on PATH or next to synapse-cli"
		return p
	}
	return checkedSidecar(ctx, opts, p, path)
}

// checkedSidecar records the sidecar found at path and whether it works there. Detail is fixed text: the
// sidecar's own output stays out of the report.
func checkedSidecar(ctx context.Context, opts Options, p ToolProbe, path string) ToolProbe {
	p.Found = true
	p.Path = path
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	err := opts.CheckSidecar(ctx, path)
	if err == nil {
		return p
	}
	p.repair = "Install the synapse-ast released with this synapse-cli for this OS and CPU, or set SYNAPSE_AST_BIN to a working one."
	switch {
	case errors.Is(err, ast.ErrNoBackend):
		p.Detail = "was built without its parser"
	case errors.Is(err, ast.ErrNotChecked):
		p.Detail = "could not be checked without a writable temporary directory"
		p.repair = "Set TMPDIR to a writable directory and rerun doctor."
	case ctx.Err() != nil:
		p.Detail = fmt.Sprintf("did not answer within %s", versionTimeout)
		p.repair = "Rerun doctor when the host is less busy, or set SYNAPSE_AST_BIN to a working synapse-ast."
	default:
		p.Detail = "failed its check on this host"
	}
	return p
}

func commandVersion(ctx context.Context, path string, args ...string) (string, error) {
	vctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(vctx, path, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if vctx.Err() != nil {
			return "", vctx.Err() // the command's own error only says that it was killed
		}
		return "", err
	}
	return out.String(), nil
}

func firstLine(s string) string {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func inventory(ctx context.Context, rootDir *os.Root, opts Options) (Inventory, error) {
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		return Inventory{}, fmt.Errorf("doctor marker registry: %w", err)
	}
	markers := reg.MarkerEcosystems()
	for name, eco := range supplementalMarkers() {
		markers[strings.ToLower(name)] = eco
	}
	hits := make([]MarkerHit, 0)
	seenHits := map[string]bool{}
	langs := map[string]int{}
	files := 0
	entries := 0
	truncated := false
	helmInput, kustomizeInput := false, false
	bunBinary := map[string]string{} // directory -> its bun.lockb, relative to root
	bunText := map[string]bool{}     // directory -> has bun.lock
	var deferred []string            // build output directories, walked after the source tree
	exhausted := false               // the entry or file budget ran out
	walkTruncated := false           // the current WalkDir call truncated
	tree := inventoryFS{rootDir}

	var unreadable ports.UnreadablePaths
	var unreadableSCA, unreadableRender, unreadableSAST, unreadableSecret, unreadableQuality pathGap
	recordGap := func(rel string, isDir bool, info fs.FileInfo) {
		unreadable.Add(rel)
		dir := rel
		if !isDir {
			dir = filepath.Dir(rel)
		}
		name := strings.ToLower(filepath.Base(rel))
		display := ports.DisplayPath(rel)
		if readsDir(dir, ownsbom.SkipDir) && (isDir || markers[name] != "" || name == "bun.lockb" || reg.MatchesPath(rel)) {
			unreadableSCA.add(display)
		}
		if misconfigReads(dir) && (isDir || misconfig.IsKustomizationName(filepath.Base(rel)) || misconfig.IsHelmChartRoot(rel) ||
			misconfig.ReadsFile(rootDir.Name(), rel) && (info == nil || misconfig.ReadsSize(info.Size()))) {
			unreadableRender.add(display)
		}
		if readsDir(dir, sast.SkipDir) && (isDir || !sast.SkipFile(rel) && (info == nil || sast.ReadsSize(rel, info.Size()))) {
			unreadableSAST.add(display)
		}
		if readsDir(dir, secretscan.SkipDir) && (isDir || !secretscan.SkipFile(rel) && (info == nil || secretscan.ReadsSize(rel, info.Size()))) {
			unreadableSecret.add(display)
		}
		if readsDir(dir, codeanalysis.SkipDir) && (isDir || !codeanalysis.SkipFile(filepath.ToSlash(rel))) {
			unreadableQuality.add(display)
		}
	}
	// visit walks the source tree when buildOutput is false, deferring every build output directory it meets,
	// and one deferred directory when it is true. Languages are counted in the source tree only, render inputs
	// wherever the misconfig scanner reads them, and dependency markers everywhere.
	visit := func(start string, buildOutput bool) fs.WalkDirFunc {
		return func(path string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			rel := filepath.FromSlash(path)
			if err != nil {
				if path == "." {
					return err
				}
				if !errors.Is(err, fs.ErrNotExist) {
					recordGap(rel, d == nil || d.IsDir(), nil)
				}
				return nil
			}
			if !buildOutput || path != start {
				entries++
				if entries > opts.MaxEntries {
					truncated, walkTruncated, exhausted = true, true, true
					return filepath.SkipAll
				}
			}
			if path != "." && depth(rel) > opts.MaxDepth {
				truncated, walkTruncated = true, true
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path != "." && !readsDir(rel, ownsbom.SkipDir) && !misconfigReads(rel) &&
					!readsDir(rel, sast.SkipDir) && !readsDir(rel, secretscan.SkipDir) && !readsDir(rel, codeanalysis.SkipDir) {
					return filepath.SkipDir
				}
				if path != "." && !buildOutput && buildOutputDir(d.Name()) {
					deferred = append(deferred, path)
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			files++
			if files > opts.MaxFiles {
				truncated, walkTruncated, exhausted = true, true, true
				return filepath.SkipAll
			}
			readsConfig := misconfigReads(filepath.Dir(rel))
			isChart := readsConfig && misconfig.IsHelmChartRoot(rel)
			info, requiresHelm, err := probeRegularFile(rootDir, rel, isChart)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				recordGap(rel, false, info)
			}
			if err != nil || info == nil {
				return nil
			}
			name := d.Name()
			lower := strings.ToLower(name)
			helmInput = helmInput || requiresHelm
			if readsConfig && misconfig.IsKustomizationName(name) {
				kustomizeInput = true
			}
			if !buildOutput {
				if lang := languageFor(name); lang != "" {
					langs[lang]++
				}
			}
			if !readsDir(filepath.Dir(rel), ownsbom.SkipDir) {
				return nil
			}
			switch lower {
			case "bun.lockb":
				bunBinary[filepath.Dir(rel)] = filepath.ToSlash(rel)
			case "bun.lock":
				bunText[filepath.Dir(rel)] = true
			}
			if ecosystem, ok := markers[lower]; ok {
				key := rel + "\x00" + lower
				if !seenHits[key] {
					seenHits[key] = true
					hits = append(hits, MarkerHit{
						Path:      filepath.ToSlash(rel),
						Name:      name,
						Ecosystem: ecosystem,
						Kind:      markerKind(lower),
					})
				}
			}
			return nil
		}
	}
	err = walkDir(tree, ".", visit(".", false))
	sourceTruncated := truncated
	renderTruncated := truncated
	for i, dir := range deferred {
		if err != nil || exhausted {
			// The budget ran out before these were walked.
			for _, rest := range deferred[i:] {
				renderTruncated = renderTruncated || misconfigReads(rest)
			}
			break
		}
		walkTruncated = false
		err = walkDir(tree, dir, visit(dir, true))
		if walkTruncated && misconfigReads(dir) {
			renderTruncated = true
		}
	}
	if err != nil && !errors.Is(err, filepath.SkipAll) {
		return Inventory{}, fmt.Errorf("doctor inventory: %w", err)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path == hits[j].Path {
			return hits[i].Name < hits[j].Name
		}
		return hits[i].Path < hits[j].Path
	})
	languages := make([]Language, 0, len(langs))
	for name, count := range langs {
		languages = append(languages, Language{Name: name, Files: count})
	}
	sort.Slice(languages, func(i, j int) bool { return languages[i].Name < languages[j].Name })
	// The same coverage rule as the acquirer: a bun.lock beside it, or in the root of a workspace that
	// lists its directory, makes a bun.lockb a leftover.
	hasBunText := func(dir string) bool { return bunText[dir] }
	var unreadBun []string
	for dir, lockb := range bunBinary {
		if !ownsbom.BunBinaryLockfileCoveredAt(rootDir, dir, hasBunText) {
			unreadBun = append(unreadBun, lockb)
		}
	}
	sort.Strings(unreadBun)
	sort.Strings(unreadable.Paths)
	return Inventory{
		Markers: hits, Languages: languages, Truncated: truncated, sourceTruncated: sourceTruncated, renderTruncated: renderTruncated,
		Unreadable: unreadable.Paths, UnreadableTotal: unreadable.Total, unreadableSCA: unreadableSCA, unreadableRender: unreadableRender,
		unreadableSAST: unreadableSAST, unreadableSecret: unreadableSecret, unreadableQuality: unreadableQuality,
		helmInput: helmInput, kustomizeInput: kustomizeInput, unreadBunLockfiles: unreadBun,
	}, nil
}

// probeRegularFile checks effective read access. Only chart candidates need content, and
// their metadata is read from the same confined descriptor whose identity was checked.
func probeRegularFile(root *os.Root, rel string, isChart bool) (fs.FileInfo, bool, error) {
	info, err := root.Lstat(rel)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, err
	}
	f, err := fssecurity.OpenWalkFile(root, rel, info)
	if err != nil {
		return info, false, err
	}
	var library bool
	if isChart {
		library, err = misconfig.ReadHelmLibraryChart(f)
	}
	return info, isChart && !library, errors.Join(err, f.Close())
}

// inventoryFS keeps both walks and directory access checks on the opened root.
// A deferred directory is a walk root too, so Stat must preserve its symlink type.
type inventoryFS struct{ *os.Root }

func (tree inventoryFS) Open(name string) (fs.File, error) { return tree.Root.FS().Open(name) }
func (tree inventoryFS) Stat(name string) (fs.FileInfo, error) {
	return tree.Lstat(filepath.FromSlash(name))
}

func (tree inventoryFS) ReadDir(name string) ([]fs.DirEntry, error) {
	dir, err := tree.OpenRoot(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	// Listing names requires only read permission on Unix. Looking up "." on this
	// directory descriptor verifies that those names can also be searched.
	if _, err := dir.Stat("."); err != nil {
		return nil, err
	}
	return fs.ReadDir(dir.FS(), ".")
}

var walkDir = fs.WalkDir

func depth(rel string) int {
	rel = filepath.Clean(rel)
	if rel == "." || rel == string(filepath.Separator) {
		return 0
	}
	return strings.Count(rel, string(filepath.Separator)) + 1
}

func supplementalMarkers() map[string]string {
	// These are manifest or companion marker names that indicate readiness gaps but are not direct
	// ownsbom parser dispatch keys. Keep their lockfile counterparts covered by DefaultRegistry.
	return map[string]string{
		"package.json":        "npm",
		"npm-shrinkwrap.json": "npm",
		"composer.json":       "composer",
		"gemfile":             "gem",
		"pyproject.toml":      "poetry",
		"go.sum":              "go",
		"settings.gradle":     "maven",
		"settings.gradle.kts": "maven",
	}
}

func markerKind(name string) string {
	switch name {
	case "package.json", "composer.json", "gemfile", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "requirements.txt", "requirements-dev.txt", "environment.yml", "environment.yaml", "conanfile.txt":
		return "manifest"
	}
	if strings.Contains(name, "lock") || strings.HasSuffix(name, ".lock") || name == "package.resolved" || name == "manifest.toml" || name == "libs.versions.toml" || name == "go.sum" {
		return "lockfile"
	}
	return "manifest"
}

// buildOutputDir names build output and caches. The owned SBOM producer prunes only ownsbom.SkipDir, so the
// scan reads the lockfiles in these directories and doctor must see them too. They can be large, so they are
// walked after the source tree, where they cannot use up the entry and file budget before the source tree's
// markers are seen. Source languages are counted outside them only; render inputs are counted in the ones the
// misconfig scanner reads (coverage, .next), see misconfigReads.
func buildOutputDir(name string) bool {
	switch name {
	case ".gradle", "__pycache__", "dist", "build", "target", "coverage", ".next":
		return true
	}
	return false
}

// misconfigReads reports whether the misconfig scanner reads files in dir, a directory relative to the scan
// root: it skips a directory by name at any depth below the root.
func misconfigReads(dir string) bool { return readsDir(dir, misconfig.SkipDir) }

// readsDir reports whether a scanner that skips the directory names skip matches, at any depth below the scan
// root, reads files in dir, a directory relative to that root.
func readsDir(dir string, skip func(string) bool) bool {
	if dir == "." || dir == "" {
		return true
	}
	for segment := range strings.SplitSeq(filepath.ToSlash(dir), "/") {
		if skip(segment) {
			return false
		}
	}
	return true
}

func languageFor(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go":
		return "Go"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	case ".ts", ".tsx":
		return "TypeScript"
	case ".py":
		return "Python"
	case ".java", ".kt", ".kts":
		return "JVM"
	case ".rb":
		return "Ruby"
	case ".php":
		return "PHP"
	case ".rs":
		return "Rust"
	case ".cs":
		return ".NET"
	case ".swift":
		return "Swift"
	case ".dart":
		return "Dart"
	case ".ex", ".exs":
		return "Elixir"
	case ".tf":
		return "Terraform"
	case ".yaml", ".yml", ".json", ".toml", ".xml":
		return "Config"
	}
	return ""
}

func readiness(inv Inventory, tools []ToolProbe) []DimensionReadiness {
	return []DimensionReadiness{
		scaReadiness(inv, tools),
		inProcessReadiness("sast", "pure-Go source analysis does not require external setup", inv.unreadableSAST, "the SAST analyzer"),
		inProcessReadiness("secret", "secret scanning runs in-process without external setup", inv.unreadableSecret, "the secret scanner"),
		misconfigReadiness(inv, tools),
		codeQualityReadiness(inv, tools),
	}
}

// inProcessReadiness is full for a scanner that needs no external setup, unless a path it reads could not
// be read: the scan skips the unreadable input.
func inProcessReadiness(dimension, reason string, gap pathGap, reader string) DimensionReadiness {
	if gap.count == 0 {
		return DimensionReadiness{Dimension: dimension, Status: StatusFull, Reason: reason}
	}
	return DimensionReadiness{
		Dimension: dimension, Status: StatusPartial,
		Reason:   reason + "; " + gap.note(reader) + ", so files there will not be scanned",
		NextStep: capitalize(unreadableNextStep),
	}
}

func misconfigReadiness(inv Inventory, tools []ToolProbe) DimensionReadiness {
	var missing []string
	if helm := toolByName(tools, "helm"); inv.helmInput && (!helm.Found || helm.versionFailed) {
		missing = append(missing, "helm")
	}
	if kustomize := toolByName(tools, "kustomize"); inv.kustomizeInput && (!kustomize.Found || kustomize.versionFailed) {
		missing = append(missing, "kustomize")
	}
	if len(missing) > 0 {
		reason := "render inputs were found but required renderers are missing or unusable: " + strings.Join(missing, ", ")
		next := "Install or repair " + strings.Join(missing, " and ") + " on the CLI host and rerun doctor."
		if toolByName(tools, "helm").versionTimedOut || toolByName(tools, "kustomize").versionTimedOut {
			next = "Rerun doctor when the host is less busy. If that does not help: " + next
		}
		if inv.renderTruncated {
			reason += "; target inventory was truncated and other requirements may be undiscovered"
			next += " Also run doctor on a smaller target tree."
		}
		if inv.unreadableRender.count > 0 {
			reason += "; " + inv.unreadableRender.note("the misconfig scanner")
			next += " Also " + unreadableNextStep
		}
		return DimensionReadiness{
			Dimension: "misconfig", Status: StatusPartial,
			Reason: reason, NextStep: next,
		}
	}
	if inv.renderTruncated || inv.unreadableRender.count > 0 {
		var reasons, steps []string
		if inv.renderTruncated {
			reasons = append(reasons, "target inventory was truncated; renderer requirements may be undiscovered")
			steps = append(steps, "Run doctor on a smaller target tree.")
		}
		if inv.unreadableRender.count > 0 {
			reasons = append(reasons, inv.unreadableRender.note("the misconfig scanner")+", so render inputs there were not searched")
			steps = append(steps, capitalize(unreadableNextStep))
		}
		return DimensionReadiness{
			Dimension: "misconfig", Status: StatusPartial,
			Reason:   strings.Join(reasons, "; "),
			NextStep: strings.Join(steps, " "),
		}
	}
	return DimensionReadiness{Dimension: "misconfig", Status: StatusFull, Reason: "local prerequisites for discovered misconfiguration inputs are available"}
}

// unreadableNextStep follows "Also " or, capitalized, starts a sentence.
const unreadableNextStep = "make the unreadable paths readable, or run doctor as a user that can read them."

func capitalize(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func paths(n int) string {
	if n == 1 {
		return "1 path"
	}
	return fmt.Sprintf("%d paths", n)
}

// pathGap counts the unreadable paths one scanner reads and keeps the first met.
type pathGap struct {
	count int
	first string
}

func (g *pathGap) add(rel string) {
	if g.count == 0 {
		g.first = rel
	}
	g.count++
}

// note names the gap for reader, the scanner that reads those directories:
// "1 path the secret scanner reads could not be read (first: src/private)".
func (g pathGap) note(reader string) string {
	return fmt.Sprintf("%s %s reads could not be read (first: %s)", paths(g.count), reader, g.first)
}

// scaUnreadableNote names the unreadable paths, whichever walk met them.
func scaUnreadableNote(inv Inventory) string {
	if inv.unreadableSCA.count == 0 {
		return ""
	}
	return fmt.Sprintf("%s could not be read (first: %s), so dependency markers there were not searched", paths(inv.unreadableSCA.count), inv.unreadableSCA.first)
}

// scaReadiness says what the scan can resolve from the markers doctor found. A truncated inventory may have
// missed some: in the source tree that leaves SCA partial, as a missed manifest changes what the scan needs;
// in build output it is only said, so a large target/ or .next/ does not make every such project partial.
// A directory doctor could not read leaves SCA partial wherever it is. Doctor prunes only what the owned SBOM
// walk prunes, so the scan reads that directory too, build output included, and its dependency inventory
// skips it and reports partial coverage.
func scaReadiness(inv Inventory, tools []ToolProbe) DimensionReadiness {
	unreadable := scaUnreadableNote(inv)
	if len(inv.Markers) == 0 {
		if inv.Truncated || unreadable != "" {
			reason, steps := "no supported dependency manifests or lockfiles were found", []string{}
			if inv.Truncated {
				reason += " before the target inventory was truncated"
				steps = append(steps, "Run doctor on a smaller target tree.")
			}
			if unreadable != "" {
				reason += "; " + unreadable
				steps = append(steps, capitalize(unreadableNextStep))
			}
			return DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: reason, NextStep: strings.Join(steps, " ")}
		}
		return DimensionReadiness{
			Dimension: "sca",
			Status:    StatusUnavailable,
			Reason:    "no supported dependency manifests or lockfiles were found",
			NextStep:  "Add or point doctor at a tree with a supported package manifest or lockfile.",
		}
	}
	if gap := firstSCAGap(inv, tools); gap != nil {
		if inv.Truncated {
			gap.Reason += "; " + scaTruncationNote(inv)
		}
		if unreadable != "" {
			gap.Reason += "; " + unreadable
		}
		if inv.sourceTruncated {
			gap.NextStep += " Also run doctor on a smaller target tree."
		}
		if unreadable != "" {
			gap.NextStep += " Also " + unreadableNextStep
		}
		return *gap
	}
	reason := "committed lockfiles or directly parsed dependency markers were found"
	if inv.Truncated {
		reason += "; " + scaTruncationNote(inv)
	}
	if unreadable != "" {
		reason += "; " + unreadable
	}
	if !inv.sourceTruncated && unreadable == "" {
		return DimensionReadiness{Dimension: "sca", Status: StatusFull, Reason: reason}
	}
	var steps []string
	if inv.sourceTruncated {
		steps = append(steps, "Run doctor on a smaller target tree.")
	}
	if unreadable != "" {
		steps = append(steps, capitalize(unreadableNextStep))
	}
	return DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: reason, NextStep: strings.Join(steps, " ")}
}

func scaTruncationNote(inv Inventory) string {
	if inv.sourceTruncated {
		return "target inventory was truncated and other dependency manifests may be undiscovered"
	}
	return "build output past the traversal limit was not searched for dependency markers"
}

func firstSCAGap(inv Inventory, tools []ToolProbe) *DimensionReadiness {
	has := markerSet(inv.Markers)
	// Checked before the package.json gap below, which would otherwise tell this user to commit a lockfile
	// they already committed.
	if len(inv.unreadBunLockfiles) > 0 {
		return &DimensionReadiness{
			Dimension: "sca", Status: StatusPartial,
			Reason: fmt.Sprintf("%s has no bun.lock covering it: bun.lockb is Bun's binary lockfile, which Synapse cannot read, "+
				"so the scan cannot report the versions Bun installed", strings.Join(inv.unreadBunLockfiles, ", ")),
			NextStep: "Run `bun install --save-text-lockfile` and commit bun.lock, or delete a leftover bun.lockb in a workspace member.",
		}
	}
	if has["package.json"] && !(has["package-lock.json"] || has["npm-shrinkwrap.json"] || has["yarn.lock"] || has["pnpm-lock.yaml"] || has["bun.lock"]) {
		if foundTool(tools, "npm") {
			return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "package.json found without a committed npm/yarn/pnpm/bun lockfile; npm is available for transitive resolution", NextStep: "Commit a lockfile for deterministic full coverage."}
		}
		return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "package.json found without a committed npm/yarn/pnpm/bun lockfile and npm is not on PATH", NextStep: "Install npm or commit package-lock.json, yarn.lock, pnpm-lock.yaml, or bun.lock."}
	}
	if has["composer.json"] && !has["composer.lock"] {
		return toolGap(tools, "composer", "composer.json found without composer.lock", "Install composer or commit composer.lock.")
	}
	if has["gemfile"] && !has["gemfile.lock"] {
		return toolGap(tools, "bundle", "Gemfile found without Gemfile.lock", "Install bundler or commit Gemfile.lock.")
	}
	if has["pyproject.toml"] && !hasAny(has, pythonLockMarkers()...) {
		return toolGap(tools, "poetry", "pyproject.toml found without a recognized Python lockfile or requirements file", "Install poetry or commit poetry.lock, uv.lock, Pipfile.lock, or requirements.txt.")
	}
	if has["pom.xml"] {
		if !foundTool(tools, "jdk") {
			return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "pom.xml found but no JDK was detected for Maven resolution", NextStep: "Install a JDK or rely on committed/resolved dependency data where available."}
		}
		if !foundTool(tools, "mvn") {
			return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "pom.xml found but mvn is not on PATH", NextStep: "Install Maven for transitive dependency resolution."}
		}
	}
	// A committed gradle.lockfile is read by the owned parser and carries the resolved tree, so no JDK or Gradle
	// is needed to resolve it (the same exemption package.json gets from its lockfile above).
	if (has["build.gradle"] || has["build.gradle.kts"] || has["settings.gradle"] || has["settings.gradle.kts"]) && !has["gradle.lockfile"] {
		if !foundTool(tools, "jdk") {
			return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "Gradle build marker found but no JDK was detected", NextStep: "Install a JDK; Gradle dependency resolution needs one."}
		}
		if !foundTool(tools, "gradle") {
			return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: "Gradle build marker found but gradle is not on PATH", NextStep: "Install a pinned gradle binary for transitive dependency resolution."}
		}
	}
	return nil
}

func hasAny(markers map[string]bool, names ...string) bool {
	for _, name := range names {
		if markers[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

func pythonLockMarkers() []string {
	return []string{
		"poetry.lock",
		"uv.lock",
		"Pipfile.lock",
		"requirements.txt",
		"requirements-dev.txt",
	}
}

func toolGap(tools []ToolProbe, tool, reason, missingStep string) *DimensionReadiness {
	if foundTool(tools, tool) {
		return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: reason + "; resolver tool is available", NextStep: "Commit the generated lockfile for deterministic full coverage."}
	}
	return &DimensionReadiness{Dimension: "sca", Status: StatusPartial, Reason: reason + " and " + tool + " is not on PATH", NextStep: missingStep}
}

// codeQualityReadiness is about the synapse-ast sidecar, and partial as well when a directory code-quality
// analysis reads could not be read: the analysis skips it and reports partial coverage.
func codeQualityReadiness(inv Inventory, tools []ToolProbe) DimensionReadiness {
	r := DimensionReadiness{
		Dimension: "code-quality",
		Status:    StatusPartial,
		Reason:    "synapse-ast sidecar was not found; complexity and deeper bug detection will be limited",
		NextStep:  "Ship synapse-ast next to synapse-cli or set SYNAPSE_AST_BIN.",
	}
	if sidecar := toolByName(tools, "synapse-ast"); sidecar.repair != "" {
		r.Reason = "synapse-ast sidecar was found but " + sidecar.Detail + "; complexity and deeper bug detection will be limited"
		r.NextStep = sidecar.repair
	} else if sidecar.Found {
		r = DimensionReadiness{
			Dimension: "code-quality",
			Status:    StatusFull,
			Reason:    "synapse-ast sidecar was found for complexity and deeper bug detection",
		}
	}
	if gap := inv.unreadableQuality; gap.count > 0 {
		r.Status = StatusPartial
		r.Reason += "; " + gap.note("code-quality analysis") + ", so files there will not be analyzed"
		if r.NextStep == "" {
			r.NextStep = capitalize(unreadableNextStep)
		} else {
			r.NextStep += " Also " + unreadableNextStep
		}
	}
	return r
}

func markerSet(markers []MarkerHit) map[string]bool {
	out := map[string]bool{}
	for _, m := range markers {
		out[strings.ToLower(m.Name)] = true
	}
	return out
}

func foundTool(tools []ToolProbe, name string) bool {
	return toolByName(tools, name).Found
}

func toolByName(tools []ToolProbe, name string) ToolProbe {
	for _, t := range tools {
		if t.Name == name {
			return t
		}
	}
	return ToolProbe{Name: name}
}
