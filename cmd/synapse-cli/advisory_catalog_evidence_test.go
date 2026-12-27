package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// copyFeed copies the documents to a new directory. The import reads files in path order, so reverse turns it around.
func copyFeed(t *testing.T, reverse bool, documents ...string) string {
	t.Helper()
	dir := t.TempDir()
	if reverse {
		documents = slices.Clone(documents)
		slices.Reverse(documents)
	}
	for i, document := range documents {
		data, err := os.ReadFile(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.json", i)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// syncLines returns what an import reports, without the name of its directory and in a fixed order.
func syncLines(dir, stdout, stderr string) []string {
	var lines []string
	for line := range strings.Lines(strings.ReplaceAll(stdout+stderr, dir, "feed")) {
		if strings.HasPrefix(line, "synapse-cli: ") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	slices.Sort(lines)
	return lines
}

// These are the measurements in docs/evidence/advisory-catalog, on the same documents.
func TestAdvisoryCatalogEvidence(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	dsn := offlineScanDSN(t)
	bin := buildCLI(t)
	const evidence = "../../docs/evidence/advisory-catalog/"
	npm, err := filepath.Glob(evidence + "npm-feed/*.json")
	if err != nil || len(npm) != 5 {
		t.Fatalf("npm feed: %v, %v", npm, err)
	}
	const eus = "../../internal/infrastructure/tools/ownadvisory/testdata/csaf-redhat-rhel94-eus-"

	for _, tc := range []struct {
		name  string
		flags []string
		files []string
		want  []string
	}{
		{"npm", nil, npm, []string{
			"synapse-cli: ingested 2 advisories, skipped 0 unparseable, 3 conflicting (from feed); status: partial",
			"synapse-cli: unresolved advisory GHSA-2222-2222-2222: reason=multiple_cve_identities identities=CVE-2099-20001,CVE-2099-20002,GHSA-2222-2222-2222 ranges=npm/fixture-alpha[SEMVER introduced=0 fixed=1.2.0; SEMVER introduced=2.0.0 fixed=2.3.0]",
			"synapse-cli: unresolved advisory GHSA-3333-3333-3333: reason=multiple_cve_identities identities=CVE-2099-20003,CVE-2099-20004,GHSA-3333-3333-3333 ranges=npm/fixture-beta[SEMVER introduced=0 fixed=0.1.10]",
			"synapse-cli: unresolved advisory GHSA-4444-4444-4444: reason=multiple_cve_identities identities=CVE-2099-20005,CVE-2099-20006,GHSA-4444-4444-4444 ranges=npm/fixture-gamma[SEMVER introduced=3.0.0 fixed=3.4.5]",
		}},
		// Four records reach the catalog, but three bindings name a package without a place in it.
		{"RHEL 9.4 EUS", []string{"--csaf"}, []string{eus + "appstream.json", eus + "baseos.json"}, []string{
			"synapse-cli: CSAF input delivered 4 advisory records for 4 distinct advisory ids; the writer persisted 4 records and skipped 0 as conflicting; an id keeps the packages of every document that describes it, each from the last revision the writer accepted unless it was later displaced",
			"synapse-cli: ingested 4 advisories, skipped 0 unparseable, 0 conflicting (from CSAF dir feed); status: partial",
			"synapse-cli: warning:   7Server-ELS (cpe:/o:redhat:rhel_els:7): unsupported Red Hat Enterprise Linux platform, 1 bindings",
			"synapse-cli: warning:   AppStream-9.4.0.Z.EUS (cpe:/a:redhat:rhel_eus:9.4::appstream): modular package stream, 1 bindings",
			"synapse-cli: warning:   BaseOS-EUS (cpe:/o:redhat:rhel_eus:9::baseos): release stream does not name one minor release, 1 bindings",
			"synapse-cli: warning: 3 Red Hat package bindings in the CSAF input were not associated with a package:",
		}},
	} {
		// The second and third import find the records of the one before.
		for i, reverse := range []bool{false, true, false} {
			dir := copyFeed(t, reverse, tc.files...)
			stdout, stderr := runWithheldCLI(t, bin, t.TempDir(), dsn, 0, append(append([]string{"sync-advisories"}, tc.flags...), dir)...)
			if got := syncLines(dir, stdout, stderr); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s, import %d:\n%s\nwant\n%s", tc.name, i+1, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		}
	}

	project := t.TempDir()
	for _, name := range []string{"package.json", "package-lock.json"} {
		data, err := os.ReadFile(evidence + "npm-project/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report := runWithheldScan(t, bin, t.TempDir(), dsn, project, 0)
	if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].ID != "CVE-2099-20007" {
		t.Errorf("vulnerabilities: %+v, want the one of the control", report.Vulnerabilities)
	}
	var withheld []string
	for _, record := range report.WithheldAdvisories {
		withheld = append(withheld, strings.Join([]string{record.RecordID, record.Package, record.Version, record.Relationship}, " "))
	}
	slices.Sort(withheld)
	if want := []string{
		"GHSA-2222-2222-2222 fixture-alpha 1.1.0 includes_version",
		"GHSA-2222-2222-2222 fixture-alpha 2.2.0 includes_version",
		"GHSA-3333-3333-3333 fixture-beta 0.1.7 includes_version",
		"GHSA-4444-4444-4444 fixture-gamma 3.4.4 includes_version",
	}; !reflect.DeepEqual(withheld, want) {
		t.Errorf("withheld: %v, want %v", withheld, want)
	}
	if got := report.outcome("sca"); got != "completed/partial/advisory_withheld" {
		t.Errorf("sca outcome: %s", got)
	}
}
