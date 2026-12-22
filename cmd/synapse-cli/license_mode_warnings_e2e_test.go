package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type licenseModeReport struct {
	ScanMode          string `json:"scan_mode"`
	ComponentLicenses []struct {
		PURL    string `json:"purl"`
		License string `json:"license"`
	} `json:"component_licenses"`
	SourceWarnings []string         `json:"source_warnings"`
	EngineCoverage map[string]any   `json:"engine_coverage"`
	EngineOutcomes []licenseOutcome `json:"engine_outcomes"`
}

type licenseOutcome struct {
	Engine    string `json:"engine"`
	Required  bool   `json:"required"`
	Execution string `json:"execution"`
	Coverage  string `json:"coverage"`
	Reason    string `json:"reason"`
}

func decodeLicenseModeReport(t *testing.T, out []byte) licenseModeReport {
	t.Helper()
	var report licenseModeReport
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v", err)
	}
	return report
}

func licenseModePairs(report licenseModeReport) []string {
	var pairs []string
	for _, c := range report.ComponentLicenses {
		pairs = append(pairs, c.PURL+"="+c.License)
	}
	slices.Sort(pairs)
	return pairs
}

// assertLicenseModeStageOutcomes checks the stage plan for a license-only scan: the three requested
// stages completed with complete coverage; the matching and security stages were not selected.
func assertLicenseModeStageOutcomes(t *testing.T, sources string, report licenseModeReport) {
	t.Helper()
	byEngine := make(map[string]licenseOutcome, len(report.EngineOutcomes))
	for _, o := range report.EngineOutcomes {
		byEngine[o.Engine] = o
	}
	for _, engine := range []string{"inventory", "dependency_resolution", "licenses"} {
		o, ok := byEngine[engine]
		if !ok || !o.Required || o.Execution != "completed" || o.Coverage != "complete" {
			t.Fatalf("sources=%q %s outcome = %+v (present=%v), want required completed/complete", sources, engine, o, ok)
		}
	}
	for _, engine := range []string{"sca", "sast", "secrets", "iac", "taint_python"} {
		o, ok := byEngine[engine]
		if !ok || o.Required || o.Execution != "not_run" || o.Reason != "not_selected" {
			t.Fatalf("sources=%q %s outcome = %+v (present=%v), want optional not_run/not_selected", sources, engine, o, ok)
		}
	}
	if status, _ := report.EngineCoverage["status"].(string); status != "complete" {
		t.Fatalf("sources=%q engine_coverage = %v, want status complete", sources, report.EngineCoverage)
	}
}

var licenseModeBannedStderr = []string{
	"selected but NOT run here",
	detectorNotRunText,
	"vulnerability DB",
}

func assertNoLicenseModeWarnings(t *testing.T, sources, format string, report *licenseModeReport, stderr string) {
	t.Helper()
	if report != nil && len(report.SourceWarnings) != 0 {
		t.Fatalf("sources=%q %s source_warnings = %q, want none", sources, format, report.SourceWarnings)
	}
	for _, banned := range licenseModeBannedStderr {
		if strings.Contains(stderr, banned) {
			t.Fatalf("sources=%q %s stderr contains %q: %.2000s", sources, format, banned, stderr)
		}
	}
}

// assertLicenseSBOM validates the exported CycloneDX document structurally: exact top-level keys (no
// diagnostics added to stdout), the 1.6 header and metadata, the four components with their bom-refs and
// licenses, and a dependency graph whose endpoints all resolve. The document also round-trips through
// the SCA CycloneDX parser.
func assertLicenseSBOM(t *testing.T, sources string, out []byte) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(out))
	var doc map[string]json.RawMessage
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("sources=%q decode --sbom output: %v", sources, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("sources=%q --sbom stdout has trailing data", sources)
	}
	allowed := map[string]bool{
		"bomFormat": true, "specVersion": true, "version": true,
		"metadata": true, "components": true, "dependencies": true,
	}
	for key := range doc {
		if !allowed[key] {
			t.Fatalf("sources=%q --sbom has unexpected top-level key %q", sources, key)
		}
	}
	for _, key := range []string{"bomFormat", "specVersion", "version", "metadata", "components"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("sources=%q --sbom is missing top-level key %q", sources, key)
		}
	}

	var header struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Version     int    `json:"version"`
	}
	if err := json.Unmarshal(out, &header); err != nil {
		t.Fatalf("sources=%q decode --sbom header: %v", sources, err)
	}
	if header.BOMFormat != "CycloneDX" || header.SpecVersion != "1.6" || header.Version != 1 {
		t.Fatalf("sources=%q --sbom header = %+v, want CycloneDX/1.6/1", sources, header)
	}

	var meta struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"components"`
		} `json:"tools"`
		Component *struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			BOMRef string `json:"bom-ref"`
		} `json:"component"`
	}
	if err := json.Unmarshal(doc["metadata"], &meta); err != nil {
		t.Fatalf("sources=%q decode --sbom metadata: %v", sources, err)
	}
	if _, err := time.Parse(time.RFC3339, meta.Timestamp); err != nil {
		t.Fatalf("sources=%q metadata.timestamp = %q, want RFC3339: %v", sources, meta.Timestamp, err)
	}
	if len(meta.Tools.Components) == 0 || meta.Tools.Components[0].Name == "" {
		t.Fatalf("sources=%q metadata.tools.components is empty: %+v", sources, meta.Tools)
	}
	if meta.Component == nil || meta.Component.Type == "" || meta.Component.Name == "" || meta.Component.BOMRef == "" {
		t.Fatalf("sources=%q metadata.component = %+v, want a named component with a bom-ref", sources, meta.Component)
	}

	var components []struct {
		Type     string `json:"type"`
		BOMRef   string `json:"bom-ref"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		PURL     string `json:"purl"`
		Licenses []struct {
			License *struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"license"`
			Expression string `json:"expression"`
		} `json:"licenses"`
	}
	if err := json.Unmarshal(doc["components"], &components); err != nil {
		t.Fatalf("sources=%q decode --sbom components: %v", sources, err)
	}
	if len(components) != 4 {
		t.Fatalf("sources=%q --sbom components = %d, want 4", sources, len(components))
	}
	refs := map[string]bool{meta.Component.BOMRef: true}
	for _, c := range components {
		if c.Type == "" || c.BOMRef == "" || c.Name == "" || c.Version == "" || c.PURL == "" || len(c.Licenses) == 0 {
			t.Fatalf("sources=%q incomplete component: %+v", sources, c)
		}
		if refs[c.BOMRef] {
			t.Fatalf("sources=%q duplicate bom-ref %q", sources, c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	if got := cycloneDXLicensePairs(t, out); !slices.Equal(got, wantLicensePairs) {
		t.Fatalf("sources=%q --sbom pairs = %v, want %v", sources, got, wantLicensePairs)
	}

	rawDeps, ok := doc["dependencies"]
	if !ok {
		t.Fatalf("sources=%q --sbom has no dependencies graph", sources)
	}
	var deps []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
	if err := json.Unmarshal(rawDeps, &deps); err != nil {
		t.Fatalf("sources=%q decode --sbom dependencies: %v", sources, err)
	}
	if len(deps) == 0 {
		t.Fatalf("sources=%q --sbom dependencies graph is empty", sources)
	}
	for _, d := range deps {
		if !refs[d.Ref] {
			t.Fatalf("sources=%q dependency ref %q does not resolve to a component bom-ref", sources, d.Ref)
		}
		for _, child := range d.DependsOn {
			if !refs[child] {
				t.Fatalf("sources=%q dependency %q target %q does not resolve to a component bom-ref", sources, d.Ref, child)
			}
		}
	}

	parsed, err := scauc.ParseCycloneDXComponents(out)
	if err != nil {
		t.Fatalf("sources=%q --sbom does not round-trip through the CycloneDX importer: %v", sources, err)
	}
	if len(parsed) != 4 {
		t.Fatalf("sources=%q imported components = %d, want 4", sources, len(parsed))
	}

	for _, banned := range append([]string{detectorNotRunText, "source_warnings"}, licenseModeBannedStderr...) {
		if strings.Contains(string(out), banned) {
			t.Fatalf("sources=%q --sbom stdout contains %q", sources, banned)
		}
	}
}

// runOfflineVulnerabilityScan runs `scan --mode vulnerabilities --offline` with the given detection
// source setting and extra arguments, for the mode-gating controls.
func runOfflineVulnerabilityScan(t *testing.T, bin, work, project, sources string, args ...string) ([]byte, string, int) {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"scan", project, "--mode", "vulnerabilities", "--offline"}, args...)...)
	cmd.Env = append(os.Environ(),
		"HOME="+work,
		"XDG_CACHE_HOME="+filepath.Join(work, ".cache"),
		"SYNAPSE_SCAN_CACHE_ENABLED=false",
		"SYNAPSE_DB_DSN=",
		"SYNAPSE_DETECTION_SOURCES="+sources,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run CLI: %v", err)
	}
	return out, stderr.String(), code
}

// TestOfflineLicenseModeWarningsAndSBOMSchema exercises the four-package fixture through the real CLI
// with and without an explicit detection source. License-only mode must be deterministic, record the
// requested stages complete and the unselected stages not_run/not_selected, keep its source warnings
// empty and its stderr free of notices for stages it never selected, and export the existing full
// CycloneDX 1.6 schema with no diagnostics on stdout. Vulnerability-mode controls still report the
// selected semantic taint engine as not run by the CLI and, for an image target, the skipped source SAST.
func TestOfflineLicenseModeWarningsAndSBOMSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	t.Setenv("SYNAPSE_PYTAINT_ENABLED", "true")
	t.Setenv("SYNAPSE_SAST_ENABLED", "true")
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeLicenseProject(t, project, "ISC")

	var firstOutcomes []licenseOutcome
	for _, sources := range []string{"", "grype"} {
		for rep := 0; rep < 2; rep++ {
			out, stderr, code := runOfflineLicenseScan(t, bin, work, project, sources, "--json")
			if code != 0 || len(out) == 0 {
				t.Fatalf("sources=%q rep=%d --json: exit %d, %d stdout bytes, want exit 0 with a report\nstderr: %.2000s", sources, rep, code, len(out), stderr)
			}
			report := decodeLicenseModeReport(t, out)
			if report.ScanMode != "licenses" {
				t.Fatalf("sources=%q scan_mode = %q, want licenses", sources, report.ScanMode)
			}
			if got := licenseModePairs(report); !slices.Equal(got, wantLicensePairs) {
				t.Fatalf("sources=%q rep=%d --json pairs = %v, want %v", sources, rep, got, wantLicensePairs)
			}
			assertLicenseModeStageOutcomes(t, sources, report)
			if firstOutcomes == nil {
				firstOutcomes = report.EngineOutcomes
			} else if !slices.Equal(firstOutcomes, report.EngineOutcomes) {
				t.Fatalf("sources=%q rep=%d engine outcomes differ:\n%+v\nvs\n%+v", sources, rep, report.EngineOutcomes, firstOutcomes)
			}
			assertNoLicenseModeWarnings(t, sources, "--json", &report, stderr)
		}
		for rep := 0; rep < 2; rep++ {
			out, stderr, code := runOfflineLicenseScan(t, bin, work, project, sources, "--sbom")
			if code != 0 || len(out) == 0 {
				t.Fatalf("sources=%q rep=%d --sbom: exit %d, %d stdout bytes, want exit 0 with a BOM\nstderr: %.2000s", sources, rep, code, len(out), stderr)
			}
			assertLicenseSBOM(t, sources, out)
			assertNoLicenseModeWarnings(t, sources, "--sbom", nil, stderr)
		}
	}

	out, stderr, code := runOfflineVulnerabilityScan(t, bin, work, project, "grype", "--json")
	if code != 0 || len(out) == 0 {
		t.Fatalf("vulnerabilities control: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	if !strings.Contains(stderr, "taint_python selected but NOT run here") {
		t.Fatalf("vulnerabilities control lost the selected-engine notice: %.2000s", stderr)
	}

	// The image reference is rejected without a pull, after the stage notices are printed.
	const badImage, sastSkipped = "Not/A Valid:ref!", "image mode – source SAST skipped"
	_, stderr, _ = runOfflineLicenseScan(t, bin, work, badImage, "", "--image", "--json")
	if !strings.Contains(stderr, "invalid image reference") || strings.Contains(stderr, sastSkipped) {
		t.Fatalf("image license scan: want the reference rejected and no SAST notice: %.2000s", stderr)
	}
	_, stderr, _ = runOfflineVulnerabilityScan(t, bin, work, badImage, "grype", "--image", "--json")
	if !strings.Contains(stderr, "invalid image reference") || !strings.Contains(stderr, sastSkipped) {
		t.Fatalf("image vulnerabilities control: want the reference rejected after the SAST notice: %.2000s", stderr)
	}
}
