package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pypiLocalFixOSV serves one PyPI advisory for "demo": introduced 0, fixed 1.0+abc.10, the record from the
// issue. Every other package is clean and every other path is a 404.
func pypiLocalFixOSV(t *testing.T) *httptest.Server {
	t.Helper()
	const record = `{"id":"GHSA-demo-0001","summary":"Demo flaw",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"PyPI","name":"demo","purl":"pkg:pypi/demo"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0+abc.10"}]}]}]}`
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
					PURL string `json:"purl"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		type vuln struct {
			ID string `json:"id"`
		}
		type result struct {
			Vulns []vuln `json:"vulns,omitempty"`
		}
		out := struct {
			Results []result `json:"results"`
		}{Results: make([]result, len(req.Queries))}
		for i, q := range req.Queries {
			if q.Package.Name == "demo" || strings.HasPrefix(q.Package.PURL, "pkg:pypi/demo@") {
				out.Results[i].Vulns = []vuln{{ID: "GHSA-demo-0001"}}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(record))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestCLIPyPILocalBuildFixes runs the real CLI on projects pinning private builds of "demo" and reads the
// `scan --json` output: a same-lineage build is offered the fix, an undecidable order is reported as such
// (not as invalid advisory data) and the match is marked unresolved, and a public release with a public fix
// keeps its result.
func TestCLIPyPILocalBuildFixes(t *testing.T) {
	bin := buildCLI(t)
	osvSrv := pypiLocalFixOSV(t)
	for _, test := range []struct {
		installed      string
		wantFix        string
		wantStatus     string
		wantUnresolved []string
		wantMatchUnres bool
	}{
		{installed: "1.0+abc.2", wantFix: "1.0+abc.10", wantStatus: "FIX_AVAILABLE"},
		{installed: "1.0", wantStatus: "FIX_ORDER_UNRESOLVED", wantUnresolved: []string{"1.0+abc.10"}, wantMatchUnres: true},
		{installed: "1.0+abd", wantStatus: "FIX_ORDER_UNRESOLVED", wantUnresolved: []string{"1.0+abc.10"}, wantMatchUnres: true},
	} {
		t.Run(test.installed, func(t *testing.T) {
			work := t.TempDir()
			project := filepath.Join(work, "app")
			if err := os.MkdirAll(project, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, "requirements.txt"), []byte("demo=="+test.installed+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := scanCommand(bin, work, project, osvSrv.URL)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, _ := cmd.Output() // --fail-on high exits 1 on the high finding; the JSON is still complete
			var doc struct {
				Vulnerabilities []struct {
					ID                      string
					Component               string
					Version                 string
					FixedVersion            string
					FixStatus               string
					FixReason               string
					Description             string
					RejectedFixedVersions   []string
					UnresolvedFixedVersions []string
					MatchUnresolved         bool
				} `json:"vulnerabilities"`
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("scan --json output is not JSON: %v\nstdout=%s\nstderr=%s", err, out, stderr.String())
			}
			var found bool
			for _, v := range doc.Vulnerabilities {
				if v.Component != "demo" {
					continue
				}
				found = true
				if v.FixedVersion != test.wantFix || v.FixStatus != test.wantStatus {
					t.Fatalf("demo %s: fix %q status %q (reason %q), want %q %q", test.installed, v.FixedVersion, v.FixStatus, v.FixReason, test.wantFix, test.wantStatus)
				}
				if v.FixStatus == "ADVISORY_DATA_INVALID" || len(v.RejectedFixedVersions) != 0 {
					t.Fatalf("valid advisory data reads as invalid: status %q rejected %v", v.FixStatus, v.RejectedFixedVersions)
				}
				if strings.Contains(v.Description, "This match is unresolved") != test.wantMatchUnres {
					t.Fatalf("demo %s: description %q, want unresolved sentence %v", test.installed, v.Description, test.wantMatchUnres)
				}
				if !slices.Equal(v.UnresolvedFixedVersions, test.wantUnresolved) || v.MatchUnresolved != test.wantMatchUnres {
					t.Fatalf("demo %s: unresolved %v match-unresolved %v, want %v %v", test.installed, v.UnresolvedFixedVersions, v.MatchUnresolved, test.wantUnresolved, test.wantMatchUnres)
				}
			}
			if !found {
				t.Fatalf("no demo finding in output\nstdout=%s\nstderr=%s", out, stderr.String())
			}
		})
	}
}
