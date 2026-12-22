// Package syft adapts SBOM generation to the SBOMGenerator port by shelling out
// to a pinned Syft binary. Importing Syft as a library would bloat the
// binary ~150-200 MB and pull in its vuln-DB management, so we exec it via argv.
package syft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sourceScheme picks Syft's source scheme for a workspace path: an OCI image layout
// (container acquisition produces one via an in-process registry pull) is scanned with `oci-dir:` so Syft reads
// it as an image; a plain source tree is scanned with `dir:`. Both pin the source type and
// stop the path being parsed as a flag.
func sourceScheme(targetRef string) string {
	if _, err := os.Stat(filepath.Join(targetRef, "oci-layout")); err == nil {
		return "oci-dir"
	}
	return "dir"
}

// fixedEnv applies to every start of Syft and wins over the operator's own settings. By default Syft runs `go list`
// in the scanned folder when go is on PATH. That can rewrite go.mod, contact hosts that an untrusted go.mod names, and
// add packages from a module cache that the cache identity does not cover. Syft also asks its vendor for a new
// version on every scan, which an offline scan must not do.
var fixedEnv = []string{"SYFT_GOLANG_USE_PACKAGES_LIB=false", "SYFT_CHECK_FOR_APP_UPDATE=false"}

// Generator runs Syft to produce an SBOM. bin is the Syft executable (path or name).
type Generator struct {
	bin    string
	runner ports.ToolRunner // optional; when set, Syft runs inside the sandbox
}

// New returns a generator using the given Syft binary (defaults to "syft" in PATH).
func New(bin string) *Generator {
	if strings.TrimSpace(bin) == "" {
		bin = "syft"
	}
	return &Generator{bin: bin}
}

// WithRunner runs Syft through a ToolRunner (the SandboxRunner) instead of a bare
// os/exec – confining the SBOM scan (read-only FS, no network, dropped caps). Syft is
// offline, so the isolated sandbox is a clean fit and the SBOM output is
// unchanged. nil keeps the direct exec.
func (g *Generator) WithRunner(r ports.ToolRunner) *Generator { g.runner = r; return g }

var _ ports.SBOMGenerator = (*Generator)(nil)
var _ ports.SBOMProducerIdentity = (*Generator)(nil)

// SBOMProducerIdentity includes the executable contents and the effective configuration
// loaded in the same execution boundary as the scan. Unidentifiable inputs disable both
// cache lookup and storage without changing normal generation.
func (g *Generator) SBOMProducerIdentity(ctx context.Context, targetRef string) (string, bool, error) {
	// A sandbox may resolve a bare name against a curated PATH rather than the host PATH.
	if g.runner != nil && !filepath.IsAbs(g.bin) {
		return "", false, nil
	}
	resolved, err := exec.LookPath(g.bin)
	if err != nil {
		return "", false, fmt.Errorf("resolve syft executable: %w", err)
	}
	cacheable, inputs, err := syftInputCacheable(ctx, targetRef)
	if err != nil || !cacheable {
		return "", false, err
	}
	file, err := os.Open(resolved)
	if err != nil {
		return "", false, fmt.Errorf("open syft executable: %w", err)
	}
	h := sha256.New()
	_, err = io.Copy(h, file)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return "", false, fmt.Errorf("read syft executable")
	}
	binaryHash := h.Sum(nil)

	dir, err := os.MkdirTemp("", "synapse-syft-")
	if err != nil {
		return "", false, fmt.Errorf("create syft working folder: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	result, err := g.start(ctx, dir, targetRef, 10*time.Second, 1<<20, "config", "--load")
	// Runner errors and stderr can contain configuration secrets; never expose them.
	if err != nil || result.ExitCode != 0 || result.TimedOut || result.Truncated || len(result.Stdout) == 0 || len(result.Stdout) > 1<<20 || len(result.Stderr) > 1<<20 {
		return "", false, nil
	}
	var config struct {
		Enrich []string `yaml:"enrich"`
		Golang struct {
			SearchLocalModCacheLicenses bool `yaml:"search-local-mod-cache-licenses"`
			SearchLocalVendorLicenses   bool `yaml:"search-local-vendor-licenses"`
			SearchRemoteLicenses        bool `yaml:"search-remote-licenses"`
			UsePackagesLib              bool `yaml:"use-packages-lib"`
		} `yaml:"golang"`
		JavaScript struct {
			SearchRemoteLicenses bool `yaml:"search-remote-licenses"`
		} `yaml:"javascript"`
		Python struct {
			SearchRemoteLicenses bool `yaml:"search-remote-licenses"`
		} `yaml:"python"`
	}
	var document yaml.Node
	if yaml.Unmarshal(result.Stdout, &document) != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return "", false, nil
	}
	hasEnrich := false
	for i := 0; i+1 < len(document.Content[0].Content); i += 2 {
		if document.Content[0].Content[i].Value == "enrich" {
			hasEnrich = true
		}
	}
	if !hasEnrich || document.Decode(&config) != nil || len(config.Enrich) != 0 ||
		config.Golang.SearchLocalModCacheLicenses || config.Golang.SearchLocalVendorLicenses ||
		config.Golang.SearchRemoteLicenses || config.Golang.UsePackagesLib ||
		config.JavaScript.SearchRemoteLicenses || config.Python.SearchRemoteLicenses {
		return "", false, nil
	}
	// The output names the working folder when Syft was given the empty configuration in it.
	configHash := sha256.Sum256(bytes.ReplaceAll(result.Stdout, []byte(dir), nil))
	return fmt.Sprintf("syft:v3:%x:%x:%s", binaryHash, configHash, inputs), true, nil
}

// Maven resolution can read mutable local or remote POMs not represented by the
// target digest. Images and archives can contain such inputs without exposing their
// names to a filesystem walk, so decline caching rather than assume they are absent.
func syftInputCacheable(ctx context.Context, targetRef string) (bool, string, error) {
	if sourceScheme(targetRef) != "dir" {
		return false, "", nil
	}
	const maxEntries = 300000 // At most the SBOM cache's fingerprint walk budget.
	entries := 0
	cacheable := true
	// Syft can catalog any file, so its identity covers the content of every regular file. The SBOM cache key is
	// file metadata only; two trees that share path, size and modification time would otherwise share an entry.
	inputs := newContentDigest(targetRef)
	err := filepath.WalkDir(targetRef, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries++
		if entries > maxEntries || entry.Type()&os.ModeSymlink != 0 {
			cacheable = false
			return fs.SkipAll
		}
		if entry.IsDir() {
			return nil
		}
		name := strings.ToLower(entry.Name())
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".pom", ".jar", ".war", ".ear", ".jpi", ".hpi", ".zip", ".tar", ".gz", ".tgz":
			cacheable = false
			return fs.SkipAll
		}
		if name == "pom.xml" {
			cacheable = false
			return fs.SkipAll
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if !inputs.add(path) {
			cacheable = false
			return fs.SkipAll
		}
		return nil
	})
	if err != nil || !cacheable {
		return false, "", err
	}
	return true, inputs.sum256(), nil
}

// Generate runs `syft scan dir:<target> -o cyclonedx-json` and maps the result
// to the domain SBOM. argv (no shell); the `dir:` source scheme both pins the
// source type and prevents the path from being parsed as a flag.
func (g *Generator) Generate(ctx context.Context, targetRef string) (*sbom.SBOM, error) {
	out, err := g.run(ctx, targetRef)
	if err != nil {
		return nil, err
	}
	comps, deps, ver, err := parseCycloneDX(out)
	if err != nil {
		return nil, fmt.Errorf("parse sbom: %w", err)
	}
	// Keep the raw CycloneDX so Grype can consume the exact SBOM (not a reconstruction).
	return &sbom.SBOM{TargetRef: targetRef, Source: "syft", GeneratorVersion: ver, Components: comps, Dependencies: deps, Raw: out}, nil
}

// run executes Syft and returns the raw CycloneDX bytes.
func (g *Generator) run(ctx context.Context, targetRef string) ([]byte, error) {
	target, err := filepath.Abs(targetRef) // Syft does not start in this process's working folder
	if err != nil {
		return nil, fmt.Errorf("resolve syft target: %w", err)
	}
	dir, err := os.MkdirTemp("", "synapse-syft-")
	if err != nil {
		return nil, fmt.Errorf("create syft working folder: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	res, err := g.start(ctx, dir, target, 0, 0, "scan", sourceScheme(target)+":"+target, "-o", "cyclonedx-json", "-q")
	if err != nil {
		return nil, fmt.Errorf("syft scan %q: %w: %s", targetRef, err, truncate(string(res.Stderr), 300))
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("syft scan %q: exit %d: %s", targetRef, res.ExitCode, truncate(string(res.Stderr), 300))
	}
	return res.Stdout, nil
}

// start runs Syft in dir, an empty folder of the caller. Syft loads .syft.yaml and similar files from its working
// folder, so it must never start in the scanned one. The limits apply to the sandbox; zero means its defaults.
func (g *Generator) start(ctx context.Context, dir, target string, timeout time.Duration, maxOut int, args ...string) (ports.ToolResult, error) {
	if g.runner != nil {
		// Isolated sandbox: bind the target dir read-only (the acquired workspace usually lives under /tmp, which
		// the sandbox masks with a fresh tmpfs). Offline tool, so no egress. It has its own clean environment.
		return g.runner.Run(ctx, ports.ToolSpec{
			Name: g.bin, Args: args, ReadOnlyPaths: []string{target}, Workdir: dir, Env: fixedEnv,
			Timeout: timeout, MaxOutputBytes: maxOut,
		})
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	bin, err := exec.LookPath(g.bin)
	if err != nil {
		return ports.ToolResult{}, err
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return ports.ToolResult{}, err
	}
	config, err := operatorConfig(ctx, bin, dir, target)
	if err != nil {
		return ports.ToolResult{}, err
	}
	return execSyft(ctx, bin, dir, config, args...)
}

func execSyft(ctx context.Context, bin, dir string, env []string, args ...string) (ports.ToolResult, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(append(append(os.Environ(), "PWD="+dir), fixedEnv...), env...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 3 * time.Second
	err := cmd.Run()
	return ports.ToolResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, err
}

// operatorConfig keeps the operator's own Syft configuration and drops every file that lies inside the scanned
// folder, which can happen when the home folder is inside it. It returns no entry when Syft can find the files itself.
func operatorConfig(ctx context.Context, bin, dir, target string) ([]string, error) {
	var keep []string
	named := strings.TrimSpace(os.Getenv("SYFT_CONFIG")) != ""
	override := named
	if named {
		for _, file := range strings.Split(os.Getenv("SYFT_CONFIG"), ",") {
			if file = strings.TrimSpace(file); file == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(file, "~"); ok {
				home, err := os.UserHomeDir()
				if err != nil {
					return nil, fmt.Errorf("resolve syft configuration: %w", err)
				}
				file = home + rest
			}
			file, err := filepath.Abs(file)
			if err != nil {
				return nil, fmt.Errorf("resolve syft configuration: %w", err)
			}
			if !insideFolder(file, target) {
				keep = append(keep, file)
			}
		}
	} else {
		// Only Syft knows the locations for each platform. One that cannot list them gets the empty configuration.
		locations, err := execSyft(ctx, bin, dir, nil, "config", "locations", "--all")
		override = err != nil
		for file := range strings.Lines(string(locations.Stdout)) {
			file = strings.TrimSpace(file)
			if info, err := os.Stat(file); !filepath.IsAbs(file) || err != nil || info.IsDir() {
				continue
			}
			if insideFolder(file, target) {
				override = true
			} else {
				keep = append(keep, file)
			}
		}
	}
	if !override {
		return nil, nil
	}
	if len(keep) == 0 {
		empty := filepath.Join(dir, "empty.yaml")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			return nil, fmt.Errorf("write empty syft configuration: %w", err)
		}
		keep = []string{empty}
	}
	return []string{"SYFT_CONFIG=" + strings.Join(keep, ",")}, nil
}

// insideFolder reports whether path, or the file it links to, lies in folder. It compares files, not names, so
// links and letter case do not matter.
func insideFolder(path, folder string) bool {
	root, err := os.Stat(folder)
	if err != nil {
		return false
	}
	paths := []string{path}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		paths = append(paths, resolved)
	}
	for _, p := range paths {
		for {
			if info, err := os.Stat(p); err == nil && os.SameFile(info, root) {
				return true
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
			p = parent
		}
	}
	return false
}

// --- CycloneDX JSON (minimal subset we consume) ---

type cdxDoc struct {
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cdxMetadata struct {
	// CycloneDX 1.5+ encodes tools as {"components":[...]}; 1.4 as a JSON array.
	Tools json.RawMessage `json:"tools"`
}

type cdxTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComponent struct {
	BOMRef     string             `json:"bom-ref"`
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	PURL       string             `json:"purl"`
	CPE        string             `json:"cpe"`
	Scope      string             `json:"scope"` // required | optional | excluded (npm dev -> excluded)
	Supplier   cdxSupplier        `json:"supplier"`
	Licenses   []cdxLicenseChoice `json:"licenses"`
	Properties []cdxProperty      `json:"properties"`
	Hashes     []cdxHash          `json:"hashes"`
}

// cdxSupplier is the CycloneDX component.supplier object; only its name is consumed (the NTIA supplier element).
type cdxSupplier struct {
	Name string `json:"name"`
}

type cdxHash struct {
	Alg     string `json:"alg"`     // e.g. "SHA-1", "SHA-256"
	Content string `json:"content"` // lowercase hex digest
}

// sha1 returns the component's lowercase-hex SHA-1 from the CycloneDX hashes, or "" if absent. This is
// the artifact fingerprint used to recover a shaded/metadata-less JAR's coordinate.
func (c cdxComponent) sha1() string {
	for _, h := range c.Hashes {
		if strings.EqualFold(h.Alg, "SHA-1") && h.Content != "" {
			return strings.ToLower(strings.TrimSpace(h.Content))
		}
	}
	return ""
}

// checksums maps every CycloneDX hash Syft emitted for the component to a domain Checksum, normalizing the
// algorithm to an SPDX-style name ("SHA-256" -> "SHA256"). This is the general integrity-digest capture (the
// separate sha1() stays for JAR-coordinate recovery). Returns nil when the component carries no hashes.
func (c cdxComponent) checksums() []sbom.Checksum {
	var out []sbom.Checksum
	for _, h := range c.Hashes {
		v := strings.TrimSpace(h.Content)
		if v == "" {
			continue
		}
		out = append(out, sbom.Checksum{Algorithm: strings.ToUpper(strings.ReplaceAll(h.Alg, "-", "")), Value: v})
	}
	return out
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// primaryLocation returns the package's on-disk manifest path AND the container
// layer (diff_id) that holds it, from Syft's `syft:location:N:path` /
// `syft:location:N:layerID` properties. The path is used to classify scope by
// directory (examples/, testdata/, …); the layerID attributes the component to
// the image layer that introduced it (Epic D), empty for non-image scans.
func (c cdxComponent) primaryLocation() (path, layerID string) {
	// Group properties by their location index N so a path and its layerID stay paired.
	type loc struct{ path, layer string }
	byIdx := map[string]*loc{}
	order := []string{}
	for _, p := range c.Properties {
		if !strings.HasPrefix(p.Name, "syft:location:") {
			continue
		}
		rest := strings.TrimPrefix(p.Name, "syft:location:") // "N:path" | "N:layerID"
		i := strings.IndexByte(rest, ':')
		if i <= 0 {
			continue
		}
		idx, field := rest[:i], rest[i+1:]
		l := byIdx[idx]
		if l == nil {
			l = &loc{}
			byIdx[idx] = l
			order = append(order, idx)
		}
		switch field {
		case "path":
			l.path = p.Value
		case "layerID":
			l.layer = p.Value
		}
	}
	// Prefer the MOST SPECIFIC location for scope classification: a per-directory
	// manifest (e.g. examples/x/package.json) over a hoisted root lockfile, and the
	// deepest path among those – so a workspace's scope wins over the shared lock.
	bestRank, bestDepth := -1, -1
	for _, idx := range order {
		l := byIdx[idx]
		if l.path == "" {
			continue
		}
		r, d := locRank(l.path), depth(l.path)
		if r > bestRank || (r == bestRank && d > bestDepth) {
			path, layerID, bestRank, bestDepth = l.path, l.layer, r, d
		}
	}
	return path, layerID
}

// rootLockfiles are hoisted lockfiles whose path carries no per-workspace scope
// signal (all workspaces' deps are flattened into them). Syft reads bun.lock and
// deno.lock as well, so they rank with the other JavaScript lockfiles.
var rootLockfiles = map[string]bool{
	"package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true, "npm-shrinkwrap.json": true,
	"bun.lock": true, "deno.lock": true,
	"gemfile.lock": true, "go.sum": true, "cargo.lock": true, "poetry.lock": true, "pipfile.lock": true,
	"composer.lock": true,
}

// locRank ranks a location: a non-lockfile manifest (1) beats a lockfile (0), so
// the workspace directory wins over the shared lock when both are recorded.
func locRank(path string) int {
	base := path
	if i := strings.LastIndexAny(path, "/\\"); i >= 0 {
		base = path[i+1:]
	}
	if rootLockfiles[strings.ToLower(base)] {
		return 0
	}
	return 1
}

func depth(path string) int { return strings.Count(path, "/") }

type cdxLicenseChoice struct {
	License    *cdxLicenseRef `json:"license"`
	Expression string         `json:"expression"`
}

type cdxLicenseRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// parseCycloneDX maps CycloneDX components to domain components, the dependency
// graph to domain edges, and extracts the Syft version. It skips main-module /
// file-level entries Syft emits without a package identity. License
// classification is deferred to the license scanner.
func parseCycloneDX(data []byte) ([]sbom.Component, []sbom.Dependency, string, error) {
	var doc cdxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, "", err
	}
	version := syftVersion(doc.Metadata.Tools)
	out := make([]sbom.Component, 0, len(doc.Components))
	refToID := make(map[string]string, len(doc.Components)) // CycloneDX bom-ref -> component identity
	for _, c := range doc.Components {
		if c.PURL == "" && (c.Name == "" || c.Version == "") {
			continue // skip entries that don't identify a package
		}
		loc, layerID := c.primaryLocation()
		if isGradleWrapperJar(loc) {
			continue // the Gradle wrapper jar is build tooling, not a dependency (Syft emits it version-UNKNOWN)
		}
		supplier, supplierSrc := sbom.SupplierWithSource(c.Supplier.Name, c.PURL)
		comp := sbom.Component{
			Name: c.Name, Version: c.Version, PURL: c.PURL, CPE: c.CPE,
			Location:       loc,
			Scope:          sbom.ClassifyScope("/", loc, c.Scope), // Syft locations are rooted at the scanned source
			Supplier:       supplier,
			SupplierSource: supplierSrc,
			LayerID:        layerID,
			SHA1:           c.sha1(),
			Checksums:      c.checksums(),
		}
		for _, lc := range c.Licenses {
			switch {
			case lc.License != nil && lc.License.ID != "":
				comp.Licenses = append(comp.Licenses, sbom.License{SPDXID: lc.License.ID, Name: lc.License.ID, Category: sbom.LicenseUnknown})
			case lc.License != nil && lc.License.URL != "":
				comp.Licenses = append(comp.Licenses, sbom.License{Name: lc.License.URL, Category: sbom.LicenseUnknown})
			case lc.License != nil && lc.License.Name != "":
				comp.Licenses = append(comp.Licenses, sbom.License{Name: lc.License.Name, Category: sbom.LicenseUnknown})
			case lc.Expression != "":
				comp.Licenses = append(comp.Licenses, sbom.License{Name: lc.Expression, Category: sbom.LicenseUnknown})
			}
		}
		out = append(out, comp)
		if c.BOMRef != "" {
			refToID[c.BOMRef] = componentID(c.Name, c.Version, c.PURL)
		}
	}

	// Translate bom-ref edges to component-identity edges, dropping any endpoint
	// that didn't resolve to a kept component (e.g. the skipped main module).
	deps := make([]sbom.Dependency, 0, len(doc.Dependencies))
	for _, d := range doc.Dependencies {
		ref, ok := refToID[d.Ref]
		if !ok {
			continue
		}
		on := make([]string, 0, len(d.DependsOn))
		seen := map[string]bool{ref: true} // de-dup targets and guard self-edges (duplicate PURLs)
		for _, t := range d.DependsOn {
			if id, ok := refToID[t]; ok && !seen[id] {
				seen[id] = true
				on = append(on, id)
			}
		}
		if len(on) > 0 {
			deps = append(deps, sbom.Dependency{Ref: ref, DependsOn: on})
		}
	}
	// Syft emits the same package as several components from different evidence sources – some
	// carrying the resolved license, some none. Collapse them by identity (PURL / name@version) and
	// union their licenses, so a license-less twin can't surface as a phantom "UNKNOWN" downstream
	// (license coverage, component audit, Excel export). Dependency edges key on component identity,
	// which is the same merge key, so they remain valid against the deduped set.
	out = sbom.DedupeComponents(out)
	return out, deps, version, nil
}

// componentID is the stable identity of a component for graph edges: its PURL,
// or name@version when it has no PURL. The web builds node ids the same way.
func componentID(name, version, purl string) string {
	if purl != "" {
		return purl
	}
	if version != "" {
		return name + "@" + version
	}
	return name
}

// syftVersion extracts Syft's version from CycloneDX metadata.tools, handling
// both the 1.5+ object form ({"components":[...]}) and the 1.4 array form.
func syftVersion(tools json.RawMessage) string {
	if len(tools) == 0 {
		return ""
	}
	var obj struct {
		Components []cdxTool `json:"components"`
	}
	if json.Unmarshal(tools, &obj) == nil {
		if v := findTool(obj.Components, "syft"); v != "" {
			return v
		}
	}
	var arr []cdxTool
	if json.Unmarshal(tools, &arr) == nil {
		if v := findTool(arr, "syft"); v != "" {
			return v
		}
	}
	return ""
}

func findTool(tools []cdxTool, name string) string {
	for _, t := range tools {
		if strings.EqualFold(t.Name, name) {
			return t.Version
		}
	}
	return ""
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// isGradleWrapperJar reports whether loc is the Gradle wrapper jar (<project>/gradle/wrapper/gradle-wrapper.jar) —
// build tooling, not a project dependency. Syft catalogs it as a version-UNKNOWN pkg:maven pseudo-
// component that can't be advisory-matched, so it is pure SBOM noise and is dropped. The suffix is anchored on
// a path separator so a directory merely ending in "gradle" (e.g. mygradle/wrapper/…) can't match; Syft always
// emits '/'-delimited location paths, so no separator normalization is needed.
func isGradleWrapperJar(loc string) bool {
	return strings.HasSuffix(loc, "/gradle/wrapper/gradle-wrapper.jar")
}
