package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeLicenseProject writes a four-package npm v3 lockfile: a@1.0.0 is the direct dependency, a depends
// on b and c, and both depend on d. Each package declares its license in the lockfile, so the inventory
// needs no registry. dLicense sets d's license, which lets one case swap in a copyleft license.
func writeLicenseProject(t *testing.T, dir, dLicense string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json": `{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0"}}`,
		"package-lock.json": `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"fixture","version":"1.0.0","dependencies":{"a":"1.0.0"}},
"node_modules/a":{"version":"1.0.0","license":"MIT","dependencies":{"b":"1.0.1","c":"1.0.2"}},
"node_modules/b":{"version":"1.0.1","license":"Apache-2.0","dependencies":{"d":"1.0.3"}},
"node_modules/c":{"version":"1.0.2","license":"BSD-3-Clause","dependencies":{"d":"1.0.3"}},
"node_modules/d":{"version":"1.0.3","license":"` + dLicense + `"}}}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

var wantLicensePairs = []string{
	"pkg:npm/a@1.0.0=MIT",
	"pkg:npm/b@1.0.1=Apache-2.0",
	"pkg:npm/c@1.0.2=BSD-3-Clause",
	"pkg:npm/d@1.0.3=ISC",
}

// runOfflineLicenseScan runs `scan --mode licenses --offline` with no database and the given detection
// source setting, and returns stdout, stderr and the exit code.
func runOfflineLicenseScan(t *testing.T, bin, work, project, sources string, args ...string) ([]byte, string, int) {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"scan", project, "--mode", "licenses", "--offline"}, args...)...)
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

func jsonLicensePairs(t *testing.T, out []byte) []string {
	t.Helper()
	var report struct {
		ScanMode          string `json:"scan_mode"`
		ComponentLicenses []struct {
			PURL    string `json:"purl"`
			License string `json:"license"`
		} `json:"component_licenses"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v", err)
	}
	if report.ScanMode != "licenses" {
		t.Fatalf("scan_mode = %q, want licenses", report.ScanMode)
	}
	var pairs []string
	for _, c := range report.ComponentLicenses {
		pairs = append(pairs, c.PURL+"="+c.License)
	}
	slices.Sort(pairs)
	return pairs
}

func cycloneDXLicensePairs(t *testing.T, out []byte) []string {
	t.Helper()
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
				Expression string `json:"expression"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom output: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	var pairs []string
	for _, c := range bom.Components {
		var ids []string
		for _, l := range c.Licenses {
			if l.License.ID != "" {
				ids = append(ids, l.License.ID)
			} else if l.Expression != "" {
				ids = append(ids, l.Expression)
			}
		}
		pairs = append(pairs, c.PURL+"="+strings.Join(ids, " OR "))
	}
	slices.Sort(pairs)
	return pairs
}

const detectorNotRunText = "did not run (tool/DB missing or errored)"

// assertMatchingNotSelected checks a license-only --json report: the matching stage is recorded as not
// selected rather than attempted, and no output blames a detection source for work that was not requested.
func assertMatchingNotSelected(t *testing.T, sources string, out []byte, stderr string) {
	t.Helper()
	var report struct {
		SourceWarnings []string `json:"source_warnings"`
		EngineOutcomes []struct {
			Engine    string `json:"engine"`
			Execution string `json:"execution"`
			Reason    string `json:"reason"`
		} `json:"engine_outcomes"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v", err)
	}
	sca := -1
	for i, o := range report.EngineOutcomes {
		if o.Engine == "sca" {
			sca = i
		}
	}
	if sca < 0 || report.EngineOutcomes[sca].Execution != "not_run" || report.EngineOutcomes[sca].Reason != "not_selected" {
		t.Fatalf("sources=%q matching stage = %+v, want not_run/not_selected", sources, report.EngineOutcomes)
	}
	for _, w := range report.SourceWarnings {
		if strings.Contains(w, detectorNotRunText) {
			t.Fatalf("sources=%q license-only report warned about an unselected detector: %q", sources, report.SourceWarnings)
		}
	}
	if strings.Contains(stderr, detectorNotRunText) {
		t.Fatalf("sources=%q license-only stderr warned about an unselected detector: %.2000s", sources, stderr)
	}
}

// TestOfflineLicenseScanNeedsNoDetectionSource runs the real CLI for a license-only inventory with no
// database and no detection source configured. Before #1968 the empty detection-source check ran first, so
// both formats exited 3 with no output, although license-only mode matches no vulnerability. An explicit,
// unused source must yield the same inventory, a copyleft dependency must still fail the --fail-on gate, and
// a mode that matches vulnerabilities must still refuse to run without a source.
func TestOfflineLicenseScanNeedsNoDetectionSource(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeLicenseProject(t, project, "ISC")

	for _, sources := range []string{"", "grype"} {
		out, stderr, code := runOfflineLicenseScan(t, bin, work, project, sources, "--json")
		if code != 0 || len(out) == 0 {
			t.Fatalf("sources=%q --json: exit %d, %d stdout bytes, want exit 0 with a report\nstderr: %.2000s", sources, code, len(out), stderr)
		}
		if got := jsonLicensePairs(t, out); !slices.Equal(got, wantLicensePairs) {
			t.Fatalf("sources=%q --json pairs = %v, want %v", sources, got, wantLicensePairs)
		}
		assertMatchingNotSelected(t, sources, out, stderr)

		out, stderr, code = runOfflineLicenseScan(t, bin, work, project, sources, "--sbom")
		if code != 0 || len(out) == 0 {
			t.Fatalf("sources=%q --sbom: exit %d, %d stdout bytes, want exit 0 with a BOM\nstderr: %.2000s", sources, code, len(out), stderr)
		}
		if got := cycloneDXLicensePairs(t, out); !slices.Equal(got, wantLicensePairs) {
			t.Fatalf("sources=%q --sbom pairs = %v, want %v", sources, got, wantLicensePairs)
		}
		if strings.Contains(string(out), detectorNotRunText) || strings.Contains(string(out), "source_warnings") || strings.Contains(stderr, detectorNotRunText) {
			t.Fatalf("sources=%q --sbom carried a detector diagnostic\nstdout: %.2000s\nstderr: %.2000s", sources, out, stderr)
		}
	}

	denied := filepath.Join(work, "denied")
	writeLicenseProject(t, denied, "AGPL-3.0-only")
	if _, stderr, code := runOfflineLicenseScan(t, bin, work, denied, "", "--json", "--fail-on", "medium"); code != exitGate {
		t.Fatalf("copyleft dependency: exit %d, want the gate exit %d\nstderr: %.2000s", code, exitGate, stderr)
	}

	cmd := exec.Command(bin, "scan", project, "--mode", "vulnerabilities", "--offline", "--json")
	cmd.Env = append(os.Environ(), "HOME="+work, "SYNAPSE_SCAN_CACHE_ENABLED=false", "SYNAPSE_DB_DSN=", "SYNAPSE_DETECTION_SOURCES=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitRuntime || len(out) != 0 {
		t.Fatalf("vulnerabilities mode without a source: %v with %d stdout bytes, want exit %d and no output", err, len(out), exitRuntime)
	}
	if !strings.Contains(stderr.String(), "no detection sources resolved") {
		t.Fatalf("vulnerabilities mode stderr = %q, want the empty-source error", stderr.String())
	}
}
