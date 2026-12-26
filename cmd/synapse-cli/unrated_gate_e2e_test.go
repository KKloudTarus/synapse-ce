package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeUnratedOSV serves one advisory for lodash 4.17.20 that carries no severity at all: no CVSS vector
// and no database_specific label, the shape Go advisories read offline commonly have.
func fakeUnratedOSV(t *testing.T) *httptest.Server {
	t.Helper()
	const advisory = `{"id":"GHSA-unrt-0000-0001","summary":"Advisory without a severity",
"affected":[{"package":{"ecosystem":"npm","name":"lodash","purl":"pkg:npm/lodash"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`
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
			if q.Package.Name == "lodash" || strings.HasPrefix(q.Package.PURL, "pkg:npm/lodash@4.17.20") {
				out.Results[i].Vulns = []vuln{{ID: "GHSA-unrt-0000-0001"}}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(advisory))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type unratedRun struct {
	code   int
	stdout []byte
	stderr string
}

func runUnratedScan(t *testing.T, bin, work, project, osvURL string, args ...string) unratedRun {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"scan", project}, args...)...)
	cmd.Env = append(os.Environ(),
		"HOME="+work,
		"XDG_CACHE_HOME="+filepath.Join(work, ".cache"),
		"SYNAPSE_SCAN_CACHE_ENABLED=false",
		"SYNAPSE_DB_DSN=",
		"SYNAPSE_DETECTION_SOURCES=osv",
		"SYNAPSE_OSV_URL="+osvURL,
		"SYNAPSE_DEPSDEV_URL="+osvURL,
		"SYNAPSE_KEV_URL="+osvURL+"/kev",
		"SYNAPSE_EPSS_URL="+osvURL+"/epss",
		"SYNAPSE_NVD_API_URL="+osvURL+"/nvd",
		"SYNAPSE_NPM_RESOLVE_ENABLED=false",
		"SYNAPSE_MANIFEST_RESOLVE_ENABLED=false",
	)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	code := 0
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("scan %v: %v", args, err)
	}
	return unratedRun{code: code, stdout: out, stderr: stderr.String()}
}

type unratedJSON struct {
	Findings []struct {
		Severity string `json:"severity"`
		DedupKey string `json:"dedup_key"`
	} `json:"findings"`
	Gate findingGate `json:"gate"`
}

// TestScanDisclosesFindingsWithoutASeverity runs the real CLI against an advisory with no severity. At
// --fail-on info, the lowest threshold, the finding is reported and the run passes, but stderr, the
// --json gate object and the SARIF run property all say one finding was not judged. --fail-on-unknown
// fails the run on it, and the same counts move to unrated_judged.
func TestScanDisclosesFindingsWithoutASeverity(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	writeLodashProject(t, project)
	osv := fakeUnratedOSV(t)
	const notice = "1 finding(s) without a severity reported but not judged by --fail-on info (use --fail-on-unknown to fail on them)"

	t.Run("json at fail-on info", func(t *testing.T) {
		r := runUnratedScan(t, bin, work, project, osv.URL, "--fail-on", "info", "--json")
		if r.code != 0 {
			t.Fatalf("exit %d, want 0\nstderr: %s", r.code, r.stderr)
		}
		var doc unratedJSON
		if err := json.Unmarshal(r.stdout, &doc); err != nil {
			t.Fatalf("decode --json: %v\n%.2000s", err, r.stdout)
		}
		unknown := 0
		for _, f := range doc.Findings {
			if f.Severity == "unknown" {
				unknown++
			}
		}
		if unknown != 1 {
			t.Fatalf("findings with unknown severity = %d, want 1: %+v", unknown, doc.Findings)
		}
		want := findingGate{FailOn: "info", UnratedNotJudged: 1}
		if doc.Gate != want {
			t.Fatalf("gate = %+v, want %+v", doc.Gate, want)
		}
		if !strings.Contains(r.stderr, notice) {
			t.Fatalf("stderr lacks the notice %q:\n%s", notice, r.stderr)
		}
	})

	t.Run("json with fail-on-unknown", func(t *testing.T) {
		r := runUnratedScan(t, bin, work, project, osv.URL, "--fail-on", "info", "--fail-on-unknown", "--json")
		if r.code != exitGate {
			t.Fatalf("exit %d, want %d\nstderr: %s", r.code, exitGate, r.stderr)
		}
		var doc unratedJSON
		if err := json.Unmarshal(r.stdout, &doc); err != nil {
			t.Fatalf("decode --json: %v", err)
		}
		want := findingGate{FailOn: "info", FailOnUnknown: true, UnratedJudged: 1}
		if doc.Gate != want {
			t.Fatalf("gate = %+v, want %+v", doc.Gate, want)
		}
		if strings.Contains(r.stderr, "not judged") {
			t.Fatalf("judged findings must not be reported as not judged:\n%s", r.stderr)
		}
		if !strings.Contains(r.stderr, "1 finding(s) without a severity (--fail-on-unknown)") {
			t.Fatalf("stderr lacks the gate verdict:\n%s", r.stderr)
		}
	})

	t.Run("human report and sarif file", func(t *testing.T) {
		sarifPath := filepath.Join(work, "out.sarif")
		r := runUnratedScan(t, bin, work, project, osv.URL, "--fail-on", "info", "--sarif-out", sarifPath)
		if r.code != 0 {
			t.Fatalf("exit %d, want 0\nstderr: %s", r.code, r.stderr)
		}
		if !strings.Contains(r.stderr, notice) {
			t.Fatalf("stderr lacks the notice %q:\n%s", notice, r.stderr)
		}
		raw, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatal(err)
		}
		var sarif struct {
			Runs []struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(raw, &sarif); err != nil || len(sarif.Runs) != 1 {
			t.Fatalf("decode sarif: %v (%d runs)", err, len(sarif.Runs))
		}
		var gate findingGate
		if err := json.Unmarshal(sarif.Runs[0].Properties["synapse.gate"], &gate); err != nil {
			t.Fatalf("sarif run lacks synapse.gate: %v\n%s", err, sarif.Runs[0].Properties)
		}
		if want := (findingGate{FailOn: "info", UnratedNotJudged: 1}); gate != want {
			t.Fatalf("sarif gate = %+v, want %+v", gate, want)
		}
	})

	t.Run("a rated advisory prints no unrated notice", func(t *testing.T) {
		rated := fakeOSV(t)
		r := runUnratedScan(t, bin, work, project, rated.URL, "--fail-on", "critical", "--json")
		if r.code != 0 {
			t.Fatalf("exit %d, want 0 (high finding below critical)\nstderr: %s", r.code, r.stderr)
		}
		var doc unratedJSON
		if err := json.Unmarshal(r.stdout, &doc); err != nil {
			t.Fatalf("decode --json: %v", err)
		}
		if want := (findingGate{FailOn: "critical"}); doc.Gate != want {
			t.Fatalf("gate = %+v, want %+v", doc.Gate, want)
		}
		if strings.Contains(r.stderr, "without a severity") {
			t.Fatalf("unexpected unrated notice:\n%s", r.stderr)
		}
	})
}
