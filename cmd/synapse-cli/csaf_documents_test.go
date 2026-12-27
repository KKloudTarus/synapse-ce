package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The built CLI imports documents that share a CVE, and then revisions of one of them.
func TestSyncCSAFDocumentsOfOneCVE(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin, dsn, work := buildCLI(t), offlineScanDSN(t), t.TempDir()
	document := func(trackingID string, day int, pkg, status string, cves ...string) string {
		vulnerabilities := make([]string, 0, len(cves))
		for _, cve := range cves {
			vulnerabilities = append(vulnerabilities, fmt.Sprintf(`{"cve":%q,"product_status":{%q:["PA"]}}`, cve, status))
		}
		return fmt.Sprintf(`{"document":{"publisher":{"namespace":"https://vendor.example"},"tracking":{"id":%q,"current_release_date":"2019-01-%02dT00:00:00Z"}},"product_tree":{"full_product_names":[{"product_id":"PA","product_identification_helper":{"cpe":"cpe:2.3:a:x:%s:1.0.0:*:*:*:*:python:*:*"}}]},"vulnerabilities":[%s]}`,
			trackingID, day, pkg, strings.Join(vulnerabilities, ","))
	}
	pool, err := postgres.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	catalog := func() string {
		t.Helper()
		var out []string
		for _, pkg := range []string{"first", "second"} {
			advisories, err := postgres.NewAdvisoryRepository(pool).ByPackage(context.Background(), "PyPI", pkg)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range advisories {
				out = append(out, pkg+":"+strings.TrimPrefix(a.ID, "CVE-2099-"))
			}
		}
		return strings.Join(out, " ")
	}
	for i, step := range []struct {
		name  string
		files []string
		want  string
	}{
		{"two documents", []string{document("V-1", 5, "first", "known_affected", "CVE-2099-0001", "CVE-2099-0002"), document("V-2", 5, "second", "known_affected", "CVE-2099-0001")}, "first:0001 first:0002 second:0001"},
		{"an older revision omits a CVE", []string{document("V-1", 4, "first", "known_affected", "CVE-2099-0002")}, "first:0001 first:0002 second:0001"},
		{"a revision omits a CVE", []string{document("V-1", 6, "first", "known_affected", "CVE-2099-0002")}, "first:0002 second:0001"},
		{"a revision has no package", []string{document("V-1", 7, "first", "known_not_affected", "CVE-2099-0002")}, "second:0001"},
		{"a revision within one import", []string{document("V-2", 6, "second", "known_affected", "CVE-2099-0001", "CVE-2099-0002"), document("V-2", 7, "second", "known_affected", "CVE-2099-0002")}, "second:0002"},
		{"an old revision that lists a CVE and one that omits it", []string{document("V-2", 3, "second", "known_affected", "CVE-2099-0001", "CVE-2099-0002"), document("V-2", 4, "second", "known_affected", "CVE-2099-0002")}, "second:0002"},
		{"an older revision read last", []string{document("V-2", 9, "second", "known_affected", "CVE-2099-0001", "CVE-2099-0002"), document("V-2", 8, "second", "known_affected", "CVE-2099-0002")}, "second:0001 second:0002"},
		{"the same after a newer one lists it", []string{document("V-2", 3, "second", "known_affected", "CVE-2099-0001", "CVE-2099-0002"), document("V-2", 4, "second", "known_affected", "CVE-2099-0002")}, "second:0001 second:0002"},
	} {
		dir := filepath.Join(work, fmt.Sprint(i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for n, data := range step.files {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", n)), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", "--csaf", dir)
		if got := catalog(); got != step.want {
			t.Errorf("%s: catalog = %q, want %q", step.name, got, step.want)
		}
	}
}

// A revision that cannot show that it dropped a CVE leaves the packages alone, and one that replaces a CVE with another
// ends with the new CVE.
func TestSyncCSAFRevisionKeepsWhatItDoesNotDrop(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	document := func(namespace string, day int, pkg, vulnerabilities string) string {
		return fmt.Sprintf(`{"document":{"publisher":{"namespace":%q},"tracking":{"id":"V-1","current_release_date":"2019-01-%02dT00:00:00Z"}},"product_tree":{"full_product_names":[{"product_id":"PA","product_identification_helper":{"cpe":"cpe:2.3:a:x:%s:1.0.0:*:*:*:*:python:*:*"}}]}%s}`,
			namespace, day, pkg, vulnerabilities)
	}
	list := func(cves ...string) string {
		out := make([]string, 0, len(cves))
		for _, cve := range cves {
			out = append(out, fmt.Sprintf(`{"cve":%q,"ids":[{"system_name":"Bugzilla","text":"BZ-77"}],"product_status":{"known_affected":["PA"]}}`, cve))
		}
		return `,"vulnerabilities":[` + strings.Join(out, ",") + `]`
	}
	const vendor, low, high = "https://vendor.example", "CVE-2099-0001", "CVE-2099-0002"
	conflict := func(day int, vulnerabilities string) string {
		return document("https://other.example", day, "q", vulnerabilities)
	}
	for _, tc := range []struct {
		name    string
		imports [][]string
		want    string
		output  string // of the last import
	}{
		{"the CVE is corrected upward", [][]string{{document(vendor, 1, "p", list(low))}, {document(vendor, 2, "p", list(high))}}, "p:" + high,
			"ingested 1 advisories, skipped 0 unparseable, 0 conflicting"},
		{"the CVE is corrected downward", [][]string{{document(vendor, 1, "p", list(high))}, {document(vendor, 2, "p", list(low))}}, "p:" + low, "removed 1 pairs"},
		{"both revisions, twice", [][]string{{document(vendor, 1, "p", list(low)), document(vendor, 2, "p", list(high))}, {document(vendor, 1, "p", list(low)), document(vendor, 2, "p", list(high))}}, "p:" + high,
			"0 conflicting"},
		{"an older revision read last has other packages", [][]string{{document(vendor, 2, "p", list(low)), document(vendor, 1, "q", list(low))}}, "p:" + low, "status: complete"},
		{"the older revision of a refused one", [][]string{{document(vendor, 1, "p", list(high))}, {conflict(1, list(low)), document(vendor, 3, "q", list(high)), document(vendor, 2, "p", `,"vulnerabilities":[{"cve":"`+high+`","product_status":{"known_affected":["PA"]}}]`), conflict(2, list())}},
			"q:" + high, "status: complete"},
		{"invalid listing cannot replace a displaced retry", [][]string{{document(vendor, 1, "p", list(high)), conflict(1, list(low)),
			document(vendor, 2, "p", strings.Replace(list(high), `"ids":`, `"title":"bad\u0000title","ids":`, 1)), conflict(2, list())}},
			"p:" + high, "skipped 1 unparseable, 0 conflicting"},
		{"the winner of a conflict is dropped", [][]string{{document(vendor, 1, "p", list(high)), conflict(1, list(low)), conflict(2, list())}, {document(vendor, 1, "p", list(high)), conflict(1, list(low)), conflict(2, list())}},
			"p:" + high, "0 conflicting"},
		{"no vulnerabilities", [][]string{{document(vendor, 1, "p", list(low))}, {document(vendor, 2, "p", "")}}, "p:" + low, "status: complete"},
		{"null vulnerabilities", [][]string{{document(vendor, 1, "p", list(low))}, {document(vendor, 2, "p", `,"vulnerabilities":null`)}}, "p:" + low, "status: complete"},
		{"an empty list", [][]string{{document(vendor, 1, "p", list(low, high))}, {document(vendor, 2, "p", list())}}, "", "removed 2 pairs"},
		{"an empty list in a file that cannot be read", [][]string{{document(vendor, 1, "p", list(low))}, {document(vendor, 2, "p", list())[1:]}}, "p:" + low, "status: partial"},
		{"a vulnerability without a CVE", [][]string{{document(vendor, 1, "p", list(low))}, {document(vendor, 2, "p", list(""))}}, "p:" + low, "status: partial"},
		{"two publishers without a namespace", [][]string{{document("", 1, "p", list(low)), document("", 2, "q", `,"vulnerabilities":[{"cve":"CVE-2099-0003","product_status":{"known_affected":["PA"]}}]`)}},
			"p:" + low + " q:CVE-2099-0003", "status: complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn, work := offlineScanDSN(t), t.TempDir()
			stdout := ""
			for i, files := range tc.imports {
				dir := filepath.Join(work, fmt.Sprint(i))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				for n, data := range files {
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", n)), []byte(data), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				stdout, _ = runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", "--csaf", dir)
			}
			if !strings.Contains(stdout, tc.output) {
				t.Errorf("output %q does not contain %q", stdout, tc.output)
			}
			pool, err := postgres.Connect(context.Background(), dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			repo := postgres.NewAdvisoryRepository(pool)
			var got []string
			for _, pkg := range []string{"p", "q"} {
				advisories, err := repo.ByPackage(context.Background(), "PyPI", pkg)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range advisories {
					got = append(got, pkg+":"+a.ID)
				}
				withheld, err := repo.WithheldAdvisories(context.Background(), []ports.AdvisoryPackageKey{{Ecosystem: "PyPI", Package: pkg}})
				if err != nil || len(withheld) > 0 {
					t.Errorf("withheld %v, err %v", withheld, err)
				}
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("catalog = %v, want %s", got, tc.want)
			}
		})
	}
}
