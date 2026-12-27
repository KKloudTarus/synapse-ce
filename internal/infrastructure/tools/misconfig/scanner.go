// Package misconfig is an owned, deterministic infrastructure-as-code / config scanner over a prepared
// workspace. It flags insecure settings in Dockerfiles, Kubernetes manifests, Helm charts (rendered via
// `helm template`), Terraform (HCL), CloudFormation (YAML/JSON), and Azure Bicep with first-party Go checks – no
// external policy engine (no OPA/Rego). Explicit-insecure settings are flagged as high/medium; recommended-hardening that is absent
// (KSV/CIS/tfsec baseline: runAsNonRoot, dropped capabilities, encryption, resource limits, ...) is
// flagged as low/medium, so coverage matches comprehensive scanners while the highs stay legible.
//
// It is READ-ONLY: it classifies files by name/content, parses them, and returns located findings. A
// parse or read error is a per-file skip, never a scan failure. Results become ungated Kind=misconfig
// findings (deterministic, publishable like SCA).
package misconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxFiles     = 50000   // bound the number of config files scanned
	maxEntries   = 1000000 // bound the total tree entries walked (huge non-config tree DoS guard)
	maxFileBytes = 5 << 20 // skip files larger than 5 MiB (manifests are small)
	sniffBytes   = 8 << 10 // read this much to decide binary-or-text
	maxValueLen  = 256     // cap an untrusted config value embedded in a finding

	// maxUnassessedReasons bounds the distinct capability-gap reasons carried on the report.
	maxUnassessedReasons = 4
)

// Scanner implements ports.MisconfigScanner with an owned ruleset.
type Scanner struct {
	skipDirs     map[string]bool
	helmBin      string           // `helm` binary for rendering Helm charts
	helmRun      ports.ToolRunner // sandbox runner for helm (API path); nil = not sandboxed
	helmDir      bool             // allow a direct host exec of helm (trusted-local CLI only)
	kustomizeBin string           // `kustomize` binary for rendering kustomizations
	kustomizeRun ports.ToolRunner // sandbox runner for kustomize (API path); nil = not sandboxed
	kustomizeDir bool             // allow a direct host exec of kustomize (trusted-local CLI only)
}

var _ ports.MisconfigScanner = (*Scanner)(nil)
var _ ports.MisconfigReporter = (*Scanner)(nil)

// New returns a scanner with the default configuration. Helm rendering is OFF by default (no runner, not
// trusted-local): `helm template` executes an untrusted chart, so a caller must opt in with WithHelmRunner
// (sandboxed, for the API) or WithHelmDirect (direct exec, for the trusted-local CLI).
func New() *Scanner {
	return &Scanner{
		skipDirs:     defaultSkipDirs,
		helmBin:      "helm",
		kustomizeBin: "kustomize",
	}
}

// defaultSkipDirs are the directories the scanner never descends into below the scan root: VCS metadata,
// dependency and virtualenv trees, and build output. It is never modified.
var defaultSkipDirs = set(".git", "node_modules", "vendor", "dist", "build", "target", ".idea",
	".gradle", ".venv", "venv", "__pycache__", "bin")

// SkipDir reports whether the scanner skips a directory with this name below the scan root, so a
// readiness check can look for render inputs exactly where the scanner reads them.
func SkipDir(name string) bool { return defaultSkipDirs[name] }

// WithHelmRunner enables Helm chart rendering confined by the given ToolRunner (the SCA sandbox), so
// `helm template` never runs unprotected on the host. Use this in the API path.
func (s *Scanner) WithHelmRunner(r ports.ToolRunner) *Scanner { s.helmRun = r; return s }

// WithHelmDirect enables Helm chart rendering via a direct host exec – ONLY for a trusted-local caller
// (the CLI), mirroring how the CLI runs the maven/gradle resolvers unsandboxed on a trusted project.
func (s *Scanner) WithHelmDirect() *Scanner { s.helmDir = true; return s }

// WithKustomizeRunner enables kustomization rendering confined by the given ToolRunner (the SCA sandbox), so
// `kustomize build` never runs unprotected on the host. Use this in the API path.
func (s *Scanner) WithKustomizeRunner(r ports.ToolRunner) *Scanner { s.kustomizeRun = r; return s }

// WithKustomizeDirect enables kustomization rendering via a direct host exec – ONLY for a trusted-local
// caller (the CLI), mirroring the Helm and maven/gradle posture.
func (s *Scanner) WithKustomizeDirect() *Scanner { s.kustomizeDir = true; return s }

// Name identifies the source on findings.
func (s *Scanner) Name() string { return "synapse-misconfig" }

// configKind is the recognised config-file type for a path.
type configKind int

const (
	cfgNone configKind = iota
	cfgDockerfile
	cfgKubernetes
	cfgTerraform
	cfgARM
	cfgCloudFormation
	cfgCompose
	cfgGithubActions
	cfgBicep
	cfgSpringConfig
	cfgOpenAPI
	cfgGitLabCI
	cfgNginx
)

// ScanConfigs walks root, classifies each regular file, and returns located misconfig findings.
// Best-effort: an unreadable or unparsable file is skipped.
func (s *Scanner) ScanConfigs(ctx context.Context, root string) ([]ports.MisconfigRawFinding, error) {
	report, err := s.ScanConfigsReport(ctx, root)
	return report.Findings, err
}

// ScanConfigsReport is the reporting form: the same findings plus what the scan could NOT evaluate. A Helm
// chart that refuses to render contributes no findings, and without this the caller cannot tell that apart
// from a chart with nothing wrong.
func (s *Scanner) ScanConfigsReport(ctx context.Context, root string) (ports.MisconfigScanReport, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return ports.MisconfigScanReport{}, fmt.Errorf("resolve scan root: %w", err)
	}
	tree, err := os.OpenRoot(absRoot)
	if err != nil {
		return ports.MisconfigScanReport{}, fmt.Errorf("open scan root: %w", err)
	}
	defer func() { _ = tree.Close() }()
	var out []ports.MisconfigRawFinding
	var kubernetes k8sScanResult
	// Kustomize (opt-in, like Helm): render each ROOT kustomization and scan the output. A manifest is
	// skipped from the raw scan ONLY when it is an explicit resource in the transitive closure of a root
	// whose render SUCCEEDED, so a base resource is not double-counted (once unpatched) while a render
	// failure or a non-referenced file never hides a finding. Disabled leaves manifests scanned raw.
	kustomizeCovered := map[string]bool{}
	unassessed := 0
	var unassessedReasons []string
	noteUnassessed := func(n int, reason string) {
		unassessed += n
		for _, have := range unassessedReasons {
			if have == reason {
				return
			}
		}
		if len(unassessedReasons) < maxUnassessedReasons {
			unassessedReasons = append(unassessedReasons, reason)
		}
	}
	// overlays names each kustomization the renderer did not apply, so the stored result can say which
	// overlay is unprocessed rather than only how many.
	var overlays []ports.MisconfigUnprocessedInput
	noteOverlay := func(relDir, reason string) {
		noteUnassessed(1, reason)
		overlays = appendUnprocessed(overlays, ports.MisconfigUnprocessedInput{Path: unprocessedPath(relDir), Kind: ports.MisconfigInputKustomization, Reason: reason})
	}
	relOf := func(dir string) string { return rootRelDir(root, dir) }
	kustomizeEnabled := s.kustomizeRun != nil || s.kustomizeDir
	if kustomizeEnabled {
		index, roots := collectKustomizations(ctx, root, s.skipDirs)
		success := map[string]bool{} // files covered by a root that rendered successfully
		failed := map[string]bool{}  // files in a root that failed to render or was not attempted
		for i, dir := range roots {
			closure := coveredFiles(dir, index)
			relDir := relOf(dir)
			if i >= maxKustomizeRenders { // past the render budget: not covered by a successful render
				for f := range closure {
					failed[f] = true
				}
				noteOverlay(relDir, "the kustomization render budget was reached, so this overlay was not applied")
				continue
			}
			res, ok, reason := s.renderKustomization(ctx, root, dir, relDir)
			if !ok {
				for f := range closure {
					failed[f] = true
				}
				noteOverlay(relDir, reason)
				continue // render failed: leave this overlay's files to the raw scan (never suppress)
			}
			mergeK8sScanResult(&kubernetes, res)
			for f := range closure {
				success[f] = true
			}
		}
		// Indexed directories outside every root closure (for example, a cycle) were never rendered.
		// Preserve their entire closure for raw scanning, including files shared with successful roots.
		reachable := walkKustomizations(index, roots, nil)
		var unreachable []string
		for dir := range index {
			if !reachable[dir] {
				unreachable = append(unreachable, dir)
			}
		}
		if len(unreachable) > 0 {
			slices.Sort(unreachable)
			for _, dir := range unreachable {
				noteOverlay(relOf(dir), "kustomizations unreachable from any render root were not rendered, so overlay patches were not applied")
			}
			walkKustomizations(index, unreachable, failed)
		}
		// Skip a file's raw scan only when EVERY root that references it rendered successfully; if any
		// referencing root failed or was skipped, keep the raw scan (a harmless double is better than a
		// suppressed finding).
		for f := range success {
			if !failed[f] {
				kustomizeCovered[f] = true
			}
		}
	}
	// Terraform is scanned in a second pass: variable defaults, locals, and *.tfvars are collected first,
	// so a misconfiguration expressed through a variable resolves to its literal before the rules run.
	// Resolution is scoped PER DIRECTORY because a Terraform module is a directory: a root variable default
	// must not be substituted into a same-named variable of a child module (which receives its value from
	// the module block, not the root default). Deferring keeps the per-directory map complete regardless of
	// walk order.
	var tfConfigs, tfVarFiles []tfInputFile
	// tfUnread holds the Terraform files that the walk saw and did not read, such as a link or a file that is too large.
	tfUnread := map[string]bool{}
	// kustomizationDirs lists the kustomizations the walk saw, by directory, for the disabled case.
	var kustomizationDirs []string
	// charts lists the Helm charts that rendered or that the report names as not rendered, by directory.
	var charts []string
	count := 0         // config files actually scanned
	walked := 0        // total tree entries visited
	truncated := false // set when a cap stopped the walk, so the caller never reads a bounded scan as complete
	// unreadable names what the walk would have read and could not: a directory it could not list, or a
	// configuration file it could not open. Nothing there was evaluated, so the report has to say where.
	var unreadable ports.UnreadablePaths
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return fmt.Errorf("walk root: %w", err)
			}
			// Skip it and scan the rest of the tree. Directories the scanner skips by name never get here,
			// since WalkDir asks before it reads them.
			unreadable.Add(relUnder(root, path))
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		walked++
		if walked > maxEntries {
			truncated = true
			return filepath.SkipAll // a pathologically large tree: stop walking regardless of file type
		}
		if d.IsDir() {
			if path == root {
				return fssecurity.CheckDirectorySearch(path)
			}
			if s.skipDirs[d.Name()] { // the root's own name (a checkout called build/) is not a vendored tree
				return filepath.SkipDir
			}
			return nil
		}
		if name := strings.ToLower(d.Name()); classifyName(name) == cfgTerraform || strings.HasSuffix(name, ".tofu") || strings.HasSuffix(name, ".tofu.json") {
			if info, e := d.Info(); e != nil || !info.Mode().IsRegular() || info.Size() > 0 {
				tfUnread[filepath.ToSlash(relUnder(root, path))] = true
			}
		}
		// Only read regular files: never follow a symlink out of the (untrusted) workspace, so a planted
		// link cannot pull an out-of-root file into the scan.
		if !d.Type().IsRegular() {
			return nil
		}
		// A Helm chart (Chart.yaml) is rendered as a whole via `helm template` and its output scanned with
		// the Kubernetes rules – the raw templates carry Go-template directives and are not valid YAML.
		// Skip a Chart.yaml bundled under a parent chart's charts/ dir (the parent render covers the subchart).
		rel := filepath.ToSlash(relUnder(root, path))
		isChart := d.Name() == "Chart.yaml"
		if isChart && !IsHelmChartRoot(rel) {
			return nil
		}
		isKustomization := IsKustomizationName(d.Name())
		if isKustomization {
			kustomizationDirs = append(kustomizationDirs, filepath.ToSlash(filepath.Dir(rel)))
		}
		raw := !isChart && ReadsFile(absRoot, rel)
		if !isChart && !isKustomization && !raw {
			return nil
		}
		if count >= maxFiles {
			truncated = true
			return filepath.SkipAll
		}
		count++
		data, e := readConfigInput(tree, rel, d, raw, isChart || isKustomization)
		if e != nil {
			unreadable.Add(rel)
		}
		if isChart {
			relDir := rootRelDir(root, filepath.Dir(path))
			result := scanHelmChart(ctx, s.helmRun, s.helmDir, s.helmBin, filepath.Dir(path), relDir)
			out = append(out, result.findings...)
			result.findings = nil
			if !IsHelmLibraryChart(path) {
				charts = append(charts, relDir)
			}
			mergeK8sScanResult(&kubernetes, result)
			return nil
		}
		if e != nil || len(data) == 0 || isBinary(data) {
			return nil
		}

		// A .tfvars file carries variable values only; collect them for resolution, never scan it for rules.
		if isTFVarsName(d.Name()) {
			tfVarFiles = append(tfVarFiles, tfInputFile{rel: rel, data: data})
			return nil
		}
		kind := classifyName(d.Name())
		if kind == cfgNone {
			// Decide by path/content: a GitHub Actions workflow lives under .github/workflows/; a Compose
			// file declares a top-level services: map; a Kubernetes manifest declares apiVersion + kind; a
			// CloudFormation template declares AWSTemplateFormatVersion or a Resources map of AWS:: types.
			switch {
			case isGitHubActionsPath(rel):
				kind = cfgGithubActions
			case isSpringConfigName(d.Name()) && looksSpringConfig(data):
				kind = cfgSpringConfig
			case isNginxConfName(absRoot, rel) && looksNginx(data):
				kind = cfgNginx
			case looksOpenAPI(data):
				kind = cfgOpenAPI
			case looksCompose(data):
				kind = cfgCompose
			case looksKubernetes(data):
				kind = cfgKubernetes
			case looksARM(data):
				kind = cfgARM
			case looksCloudFormation(data):
				kind = cfgCloudFormation
			default:
				return nil
			}
		}
		switch kind {
		case cfgDockerfile:
			out = append(out, scanDockerfile(rel, data)...)
		case cfgKubernetes:
			// A manifest that a SUCCESSFUL kustomize render already covered (an explicit resource in a root's
			// closure) is patched in the render, so scanning it raw as well would double-count the resource.
			if !kustomizeCovered[path] {
				result := scanKubernetes(ctx, rel, data)
				if isHelmTemplate(rel, charts) {
					// The chart stands for its templates: its render was read, or the report names it. The
					// walk reads Chart.yaml before the directories beside it.
					result.partialLists, result.unevaluated = nil, nil
				}
				mergeK8sScanResult(&kubernetes, result)
			}
		case cfgTerraform:
			// Defer: Terraform is evaluated per module directory after the walk, so a child module sees the
			// inputs its parent binds and a variable file is applied in Terraform's own precedence order.
			tfConfigs = append(tfConfigs, tfInputFile{rel: rel, data: data})
			delete(tfUnread, rel)
		case cfgARM:
			out = append(out, scanARM(rel, data)...)
		case cfgBicep:
			out = append(out, scanBicep(rel, data)...)
		case cfgCloudFormation:
			out = append(out, scanCloudFormation(rel, data)...)
		case cfgCompose:
			out = append(out, scanCompose(rel, data)...)
		case cfgGithubActions:
			out = append(out, scanGitHubActions(rel, data)...)
		case cfgSpringConfig:
			out = append(out, scanSpringConfig(rel, data)...)
		case cfgOpenAPI:
			out = append(out, scanOpenAPI(rel, data)...)
		case cfgGitLabCI:
			out = append(out, scanGitLabCI(rel, data)...)
		case cfgNginx:
			out = append(out, scanNginx(rel, data)...)
		}
		return nil
	})
	if walkErr != nil {
		return ports.MisconfigScanReport{Findings: out}, fmt.Errorf("misconfig scan: %w", walkErr) // e.g. context cancellation
	}
	// A kustomization in the tree that nothing rendered is an overlay whose patches were never applied. The
	// base manifests were still scanned raw, so this is a coverage gap, never a lost scan.
	if !kustomizeEnabled {
		for _, dir := range kustomizationDirs {
			noteOverlay(dir, "kustomization rendering is not enabled for this scan, so overlay patches were not applied")
		}
	}
	// Second Terraform pass: parse every module, resolve its variables, locals and module inputs within the
	// bounded contract, and scan the normalized source in which each attribute carries its effective value.
	tfWorkspace, err := buildTFWorkspace(ctx, tfConfigs, tfVarFiles)
	if err != nil {
		return ports.MisconfigScanReport{Findings: out}, fmt.Errorf("misconfig scan: %w", err)
	}
	tfWorkspace.truncated = truncated
	tfWorkspace.partial = map[string]bool{}
	for rel := range tfUnread {
		tfWorkspace.partial[filepath.ToSlash(filepath.Dir(rel))] = true
	}
	tfFindings, tfUnresolved, tfSkippedScenarios, err := tfWorkspace.scanWorkspace(ctx)
	if err != nil {
		return ports.MisconfigScanReport{Findings: out}, fmt.Errorf("misconfig scan: %w", err)
	}
	out = append(out, tfFindings...)
	if tfSkippedScenarios > 0 {
		noteUnassessed(tfSkippedScenarios, "the Terraform variable-file scenario budget was reached, so those configurations were not evaluated")
	}
	if n := len(tfWorkspace.skippedInstances); n > 0 {
		noteUnassessed(n, "a Terraform for_each collection exceeded the instance budget, so those instances were read only as written")
	}
	if n := len(tfWorkspace.skippedCallSites); n > 0 {
		noteUnassessed(n, "the Terraform module call-site budget was reached, so those callers' configurations were not evaluated: "+tfNameSites(tfWorkspace.skippedCallSites))
	}
	if n := len(kubernetes.partialLists); n > 0 {
		noteUnassessed(n, "a Kubernetes object or List item could not be read, so it was not evaluated: "+tfNameSites(kubernetes.partialLists))
	}
	if n := len(kubernetes.unfinished); n > 0 {
		noteUnassessed(n, "a Kubernetes object takes too much work to read, usually because its aliases repeat, so that object was not evaluated: "+tfNameSites(kubernetes.unfinished))
	}
	unresolved := append(tfUnresolved, kubernetes.unevaluated...)
	slices.Sort(unresolved)
	unresolved = slices.Compact(unresolved)
	out = append(out, kubernetes.findings...)
	out = append(out, networkPolicyFindings(kubernetes)...)
	out = append(out, secretReaderFindings(kubernetes)...)
	return ports.MisconfigScanReport{
		Findings:           out,
		UnrenderedCharts:   kubernetes.chartRenderFailures,
		ChartRenderReasons: kubernetes.chartRenderReasons,
		Truncated:          truncated,
		UnresolvedInputs:   unresolved,
		UnassessedInputs:   unassessed,
		UnassessedReasons:  unassessedReasons,
		Unreadable:         unreadable,
		UnprocessedInputs:  sortedUnprocessed(appendUnprocessed(kubernetes.unprocessed, overlays...)),
	}, nil
}

// rootRelDir returns dir relative to the scan root in slash form, and "" for the root itself. filepath.Rel
// cleans both sides, so a root given with a trailing separator still matches the cleaned directory
// filepath.Dir returns, and no host directory component survives into a stored path. A directory outside
// the root, which the walk never yields, also maps to "" rather than to its host path.
func rootRelDir(root, dir string) string {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// unprocessedPath names the scan root itself "." so an input at the root still has a visible path.
func unprocessedPath(relDir string) string {
	if relDir == "" {
		return "."
	}
	return relDir
}

// sortedUnprocessed orders inputs by path then kind, so two scans of the same tree store the same list.
func sortedUnprocessed(in []ports.MisconfigUnprocessedInput) []ports.MisconfigUnprocessedInput {
	slices.SortStableFunc(in, func(a, b ports.MisconfigUnprocessedInput) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	return in
}

// readConfigInput checks effective access to every render descriptor, including those the
// raw scan skips. When the raw scan needs content, it reads from the same regular file.
func readConfigInput(tree *os.Root, rel string, entry fs.DirEntry, raw, descriptor bool) ([]byte, error) {
	info, err := entry.Info()
	if err != nil {
		return nil, err
	}
	raw = raw && ReadsSize(info.Size())
	if !raw && !descriptor {
		return nil, nil
	}
	f, err := fssecurity.OpenWalkFile(tree, rel, info)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if !raw {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if len(data) > maxFileBytes {
		return nil, err
	}
	return data, err
}

// relUnder is path relative to root for a report, or path itself when it does not sit under root.
func relUnder(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return rel
}

// ReadsFile reports whether a relative file under the absolute scan root is a configuration candidate.
func ReadsFile(root, rel string) bool {
	name := filepath.Base(rel)
	return classifyName(name) != cfgNone || isTFVarsName(name) || maybeYAML(name) || maybeCFN(name) || isSpringConfigName(name) || isNginxConfName(root, rel)
}

// ReadsSize reports whether the raw configuration scan opens a candidate of this size.
func ReadsSize(size int64) bool { return size != 0 && size <= maxFileBytes }

// isTFVarsName recognises a Terraform variable-values file in either syntax (*.tfvars, *.tfvars.json). Its
// assignments feed variable resolution but are never scanned for misconfigurations.
func isTFVarsName(name string) bool {
	return isTFVarsFileName(name)
}

// classifyName recognises a Dockerfile by conventional names; YAML is decided later by content.
func classifyName(name string) configKind {
	if name == "Dockerfile" || name == "Containerfile" ||
		strings.HasPrefix(name, "Dockerfile.") ||
		strings.HasSuffix(strings.ToLower(name), ".dockerfile") {
		return cfgDockerfile
	}
	if l := strings.ToLower(name); strings.HasSuffix(l, ".tf") || (strings.HasSuffix(l, ".tf.json") && !isTFVarsFileName(l)) {
		return cfgTerraform
	}
	if strings.HasSuffix(strings.ToLower(name), ".bicep") {
		return cfgBicep
	}
	if isComposeName(name) {
		return cfgCompose
	}
	// A pipeline file is recognised by name: a template repository's `<name>.gitlab-ci.yml` is included
	// verbatim into other projects' pipelines, so it is the same surface as the root file.
	if isGitLabCIName(name) {
		return cfgGitLabCI
	}
	return cfgNone
}

func maybeYAML(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// maybeCFN lets a .json or .template file through to the content sniff, since CloudFormation templates
// are commonly written in either (YAML .yaml/.yml is already covered by maybeYAML).
func maybeCFN(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".json" || ext == ".template"
}

// looksKubernetes is a cheap pre-filter so we only parse input that declares a Kubernetes object, not every
// CI/compose/config file in the tree. Both authoring syntaxes count: the YAML form `apiVersion:` and the
// JSON form `"apiVersion":`. A JSON manifest is the same resource as its YAML equivalent and must produce
// the same findings; YAML is a superset of JSON, so the same parser reads both.
func looksKubernetes(data []byte) bool {
	t := string(data)
	if strings.Contains(t, "apiVersion:") && strings.Contains(t, "kind:") {
		return true
	}
	if !strings.Contains(t, `"apiVersion"`) || !strings.Contains(t, `"kind"`) {
		return false
	}
	// A JSON document is decided at its ROOT. An ARM deployment template carries both apiVersion and kind
	// inside its resources, so a substring test claimed every such template as a Kubernetes manifest and
	// handed it to a parser that then found no top-level kind and scanned nothing.
	return looksKubernetesJSONRoot(data)
}

// looksKubernetesJSONRoot reports whether the document's own root declares a Kubernetes object, either
// directly or as a List of them.
func looksKubernetesJSONRoot(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var apiVersion, kind, armSchema, armContent bool
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := tok.(string)
		if !ok {
			return false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return false
		}
		switch key {
		case "apiVersion":
			var v string
			if json.Unmarshal(raw, &v) == nil && v != "" {
				apiVersion = true
			}
		case "kind":
			var v string
			if json.Unmarshal(raw, &v) == nil && v != "" {
				kind = true
			}
		case "$schema":
			armSchema = true
		case "contentVersion":
			armContent = true
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	// An ARM template declares its own schema and contentVersion at the root; a Kubernetes object does not.
	if armSchema && armContent {
		return false
	}
	return apiVersion && kind
}

// looksCloudFormation is a cheap pre-filter for a CloudFormation template: it declares the format version
// or a Resources map whose entries carry AWS:: types. Specific enough to skip an ordinary JSON/YAML file.
func looksCloudFormation(data []byte) bool {
	t := string(data)
	return strings.Contains(t, "AWSTemplateFormatVersion") || (strings.Contains(t, "Resources") && strings.Contains(t, "AWS::"))
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > sniffBytes {
		n = sniffBytes
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// clip bounds an untrusted config value before it is embedded in a finding, so a crafted manifest or
// Dockerfile cannot push a multi-MB string into the finding, the hash-chained evidence seal, or the
// report. It trims to a whole-UTF-8 boundary so the finding text stays valid.
func clip(s string) string {
	if len(s) <= maxValueLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxValueLen], "") + "…"
}
