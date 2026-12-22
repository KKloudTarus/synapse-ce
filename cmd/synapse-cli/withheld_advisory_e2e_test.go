package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// withheldScan is the part of a --json scan report this test reads.
type withheldScan struct {
	EngineCoverage struct {
		Status string `json:"status"`
	} `json:"engine_coverage"`
	EngineOutcomes []struct {
		Engine    string `json:"engine"`
		Execution string `json:"execution"`
		Coverage  string `json:"coverage"`
		Reason    string `json:"reason"`
	} `json:"engine_outcomes"`
	Vulnerabilities []struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	} `json:"vulnerabilities"`
	SourceWarnings     []string `json:"source_warnings"`
	WithheldAdvisories []struct {
		SourceID     string   `json:"source_id"`
		RecordID     string   `json:"record_id"`
		Reason       string   `json:"reason"`
		Identities   []string `json:"identities"`
		Ecosystem    string   `json:"ecosystem"`
		Package      string   `json:"package"`
		Version      string   `json:"version"`
		Relationship string   `json:"relationship"`
	} `json:"withheld_advisories"`
}

func (r withheldScan) outcome(engine string) string {
	for _, o := range r.EngineOutcomes {
		if o.Engine == engine {
			return o.Execution + "/" + o.Coverage + "/" + o.Reason
		}
	}
	return ""
}

func (r withheldScan) warning(part string) string {
	for _, w := range r.SourceWarnings {
		if strings.Contains(w, part) {
			return w
		}
	}
	return ""
}

// The issue's case, through the real binary: an OSV feed carries a record that joins two CVE identities, so
// the catalog withholds it. A scan of a package version that record covers must name the record by its
// source identity, report the vulnerability engine partial, and fail --require-complete. A scan of a package
// no withheld record names is unchanged, and so is a version the record's ranges exclude, apart from the
// notice. Re-importing the record with one CVE identity merges it, which clears the notice and reports the
// vulnerability.
func TestScanDisclosesWithheldAdvisoryRecords(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	dsn := offlineScanDSN(t)
	bin := buildCLI(t)
	work := t.TempDir()

	conflicting := filepath.Join(work, "feed-conflicting")
	writeOSVRecord(t, conflicting, "GHSA-37CH-88JC-XWX2", []string{"CVE-2099-1001", "CVE-2099-1002"}, "path-to-regexp", "0.1.10")
	writeOSVRecord(t, conflicting, "GHSA-QQQQ-QQQQ-QQQQ", []string{"CVE-2099-2001"}, "left-pad", "1.3.0")
	stdout, stderr := runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", conflicting)
	if !strings.Contains(stdout, "1 conflicting") || !strings.Contains(stdout, "status: partial") {
		t.Fatalf("the import must report the withheld record as partial:\n%s", stdout)
	}
	if !strings.Contains(stderr, "unresolved advisory GHSA-37CH-88JC-XWX2: reason=multiple_cve_identities") {
		t.Fatalf("the import must name the withheld record:\n%s", stderr)
	}

	affected := writeNPMLockProject(t, filepath.Join(work, "affected"), "path-to-regexp", "0.1.7")
	excluded := writeNPMLockProject(t, filepath.Join(work, "excluded"), "path-to-regexp", "0.1.12")
	control := writeNPMLockProject(t, filepath.Join(work, "control"), "minimist", "1.2.6")

	scan := runWithheldScan(t, bin, work, dsn, affected, 0)
	if got := scan.outcome("sca"); got != "completed/partial/advisory_withheld" {
		t.Fatalf("affected: sca outcome %q, want completed/partial/advisory_withheld", got)
	}
	if scan.EngineCoverage.Status != "partial" {
		t.Fatalf("affected: engine coverage %q, want partial", scan.EngineCoverage.Status)
	}
	if len(scan.WithheldAdvisories) != 1 {
		t.Fatalf("affected: withheld advisories %+v, want one", scan.WithheldAdvisories)
	}
	notice := scan.WithheldAdvisories[0]
	if notice.SourceID != "cli-osv-bulk" || notice.RecordID != "GHSA-37CH-88JC-XWX2" || notice.Reason != "multiple_cve_identities" ||
		strings.Join(notice.Identities, ",") != "CVE-2099-1001,CVE-2099-1002,GHSA-37CH-88JC-XWX2" ||
		notice.Ecosystem != "npm" || notice.Package != "path-to-regexp" || notice.Version != "0.1.7" || notice.Relationship != "includes_version" {
		t.Fatalf("affected: notice %+v", notice)
	}
	if w := scan.warning("withheld record GHSA-37CH-88JC-XWX2 from source cli-osv-bulk"); !strings.Contains(w, "its ranges include this version") {
		t.Fatalf("affected: no source warning naming the withheld record in %q", scan.SourceWarnings)
	}
	_, stderr = runWithheldCLI(t, bin, work, dsn, exitGate, withheldScanArgs(affected, "--require-complete")...)
	if !strings.Contains(stderr, "required scan coverage is partial") {
		t.Fatalf("affected: --require-complete must fail on the withheld record:\n%s", stderr)
	}

	for name, project := range map[string]string{"control": control, "excluded": excluded} {
		scan := runWithheldScan(t, bin, work, dsn, project, 0)
		if got := scan.outcome("sca"); got != "completed/complete/" {
			t.Fatalf("%s: sca outcome %q, want completed/complete", name, got)
		}
		runWithheldCLI(t, bin, work, dsn, 0, withheldScanArgs(project, "--require-complete")...)
		switch name {
		case "control":
			if len(scan.WithheldAdvisories) != 0 || scan.warning("withheld record") != "" {
				t.Fatalf("control: a package no withheld record names must carry no notice: %+v %q", scan.WithheldAdvisories, scan.SourceWarnings)
			}
		case "excluded":
			if len(scan.WithheldAdvisories) != 1 || scan.WithheldAdvisories[0].Relationship != "excludes_version" {
				t.Fatalf("excluded: notice %+v, want one excludes_version notice", scan.WithheldAdvisories)
			}
		}
	}

	resolved := filepath.Join(work, "feed-resolved")
	writeOSVRecord(t, resolved, "GHSA-37CH-88JC-XWX2", []string{"CVE-2099-1001"}, "path-to-regexp", "0.1.10")
	stdout, _ = runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", resolved)
	if !strings.Contains(stdout, "status: complete") {
		t.Fatalf("the resolving import must be complete:\n%s", stdout)
	}
	scan = runWithheldScan(t, bin, work, dsn, affected, 0)
	if got := scan.outcome("sca"); got != "completed/complete/" {
		t.Fatalf("after resolution: sca outcome %q, want completed/complete", got)
	}
	if len(scan.WithheldAdvisories) != 0 || scan.warning("withheld record") != "" {
		t.Fatalf("after resolution: the notice must clear: %+v %q", scan.WithheldAdvisories, scan.SourceWarnings)
	}
	found := false
	for _, v := range scan.Vulnerabilities {
		if v.ID == "CVE-2099-1001" || strings.Contains(strings.Join(v.Aliases, ","), "GHSA-37CH-88JC-XWX2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("after resolution: the merged record must be reported: %+v", scan.Vulnerabilities)
	}
	runWithheldCLI(t, bin, work, dsn, 0, withheldScanArgs(affected, "--require-complete")...)
}

func withheldScanArgs(project string, extra ...string) []string {
	return append([]string{"scan", project, "--offline", "--json", "--mode", "vulnerabilities", "--fail-on", "critical"}, extra...)
}

func runWithheldScan(t *testing.T, bin, work, dsn, project string, wantExit int) withheldScan {
	t.Helper()
	stdout, stderr := runWithheldCLI(t, bin, work, dsn, wantExit, withheldScanArgs(project)...)
	var report withheldScan
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode --json report: %v\nstderr: %.4000s", err, stderr)
	}
	return report
}

// runWithheldCLI runs the CLI against the isolated database with the owned advisory store as the only
// detection source, and checks the exit code.
func runWithheldCLI(t *testing.T, bin, work, dsn string, wantExit int, args ...string) (stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(),
		"HOME="+work,
		"XDG_CACHE_HOME="+filepath.Join(work, ".cache"),
		"SYNAPSE_SCAN_CACHE_ENABLED=false",
		"SYNAPSE_DB_DSN="+dsn,
		"SYNAPSE_DETECTION_SOURCES=advisory-store",
		"SYNAPSE_OWNED_ADVISORY=true",
		"SYNAPSE_NPM_RESOLVE_ENABLED=false",
		"SYNAPSE_MANIFEST_RESOLVE_ENABLED=false",
	)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if code != wantExit {
		t.Fatalf("%v: exit %d, want %d\nstdout: %.2000s\nstderr: %.4000s", args, code, wantExit, out.String(), errOut.String())
	}
	return out.String(), errOut.String()
}

// writeOSVRecord writes one OSV record affecting an npm package below fixed into dir.
func writeOSVRecord(t *testing.T, dir, id string, aliases []string, pkg, fixed string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	record := map[string]any{
		"schema_version": "1.6.0",
		"id":             id,
		"modified":       "2026-11-01T00:00:00Z",
		"published":      "2026-11-01T00:00:00Z",
		"aliases":        aliases,
		"summary":        "test record for " + pkg,
		"affected": []any{map[string]any{
			"package": map[string]any{"ecosystem": "npm", "name": pkg},
			"ranges": []any{map[string]any{
				"type":   "SEMVER",
				"events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": fixed}},
			}},
		}},
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeNPMLockProject writes an npm project whose lockfile pins one package version, and returns its root.
func writeNPMLockProject(t *testing.T, dir, pkg, version string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"` + pkg + `":"` + version + `"}}`
	lock := `{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"app","version":"1.0.0","dependencies":{"` + pkg + `":"` + version + `"}},
"node_modules/` + pkg + `":{"version":"` + version + `"}}}`
	for name, body := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
