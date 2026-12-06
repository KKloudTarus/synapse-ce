package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeOSV answers the two OSV endpoints the scan uses: lodash 4.17.20 carries one high advisory, every
// other package is clean. Any other path is a 404, so the best-effort enrichers pointed here fail fast
// instead of reaching the network.
func fakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	const advisory = `{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"npm","name":"lodash","purl":"pkg:npm/lodash"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
"database_specific":{"severity":"HIGH"}}`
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
				out.Results[i].Vulns = []vuln{{ID: "GHSA-35jh-r3h4-6jhm"}}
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

// buildCLI compiles this command into a temp dir, so the test exercises the real flag parsing and the
// process exit code.
func buildCLI(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	bin := filepath.Join(t.TempDir(), "synapse-cli")
	if runtime.GOOS == "windows" {
		bin += ".exe" // go build -o adds no suffix, and exec.Command finds no extensionless binary on Windows
	}
	cmd := exec.Command(goBin, "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// writeLodashProject writes an npm project that pins lodash 4.17.20 at the root of dir.
func writeLodashProject(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},
"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// writeFileFindingProject writes root-level files that yield a SAST, a misconfig and a secret finding. The
// token is derived at run time so no credential-shaped literal sits in the repository.
func writeFileFindingProject(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("synapse-scope-root"))
	token := "ghp_" + hex.EncodeToString(sum[:])[:36]
	files := map[string]string{
		"app.rb": "def run(x)\n eval(params[:x])\nend\n",
		"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n" +
			"    image: nginx:1.25.3\n    securityContext:\n      privileged: true\n",
		"config.py": "GITHUB_TOKEN = \"" + token + "\"\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type e2eFinding struct {
	Title    string `json:"title"`
	Kind     string `json:"kind"`
	Scope    string `json:"scope"`
	Severity string `json:"severity"`
}

// scanGate runs `scan <project> --fail-on high --json` with every network endpoint pointed at osvURL and
// returns the exit code and the reported findings. env entries override the defaults (the last one wins).
func scanGate(t *testing.T, bin, work, project, osvURL string, env ...string) (int, []e2eFinding) {
	t.Helper()
	cmd := scanCommand(bin, work, project, osvURL, env...)
	out, err := cmd.Output()
	code := 0
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("scan %s: %v", project, err)
	}
	var report struct {
		Findings []e2eFinding `json:"findings"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		var stderr []byte
		if exitErr != nil {
			stderr = exitErr.Stderr
		}
		t.Fatalf("decode --json report for %s (exit %d): %v\nstdout: %.2000s\nstderr: %.2000s", project, code, err, out, stderr)
	}
	return code, report.Findings
}

// scanCommand is `scan <project> --fail-on high --json` with every network endpoint pointed at osvURL. env
// entries override the defaults (the last one wins).
func scanCommand(bin, work, project, osvURL string, env ...string) *exec.Cmd {
	cmd := exec.Command(bin, "scan", project, "--fail-on", "high", "--json")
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
	cmd.Env = append(cmd.Env, env...)
	return cmd
}

// e2eProjects are scan roots relative to a temp dir. plain/app is the control with no reserved name
// anywhere. The others put a reserved directory name above the project, or make it the project's own
// directory name, which the scanners' skip lists (vendor, build) must also ignore at the root.
var e2eProjects = []string{
	"plain/app",
	"demo/app", "test/app", "docs/app", "vendor/app", "examples/app", "bench/app", "fixtures/app",
	"runner/work/vendor", "runner/work/build",
}

// TestScanFailOnHighIgnoresReservedNamesAboveTheScanRoot is the end-to-end guard for the gate bypass: a
// CI checkout at .../demo/app (or .../test/app) is a production project, and a high advisory on one of
// its own dependencies must fail --fail-on high with exit code 1. A directory name above the scan root
// says nothing about the project, so it may not demote the finding to a background scope.
func TestScanFailOnHighIgnoresReservedNamesAboveTheScanRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	for _, rel := range e2eProjects {
		t.Run(rel, func(t *testing.T) {
			work := t.TempDir()
			project := filepath.Join(work, filepath.FromSlash(rel))
			writeLodashProject(t, project)
			code, findings := scanGate(t, bin, work, project, osvSrv.URL)
			if code != exitGate {
				t.Fatalf("scan of %s: exit %d, want %d (gate)\nfindings: %+v", rel, code, exitGate, findings)
			}
			var lodash int
			for _, f := range findings {
				if strings.Contains(strings.ToLower(f.Title), "lodash") {
					lodash++
					if f.Scope != "production" {
						t.Errorf("lodash finding %q scope = %q, want production", f.Title, f.Scope)
					}
				}
			}
			if lodash == 0 {
				t.Fatalf("no lodash finding in the report: %+v", findings)
			}
		})
	}
}

// TestScanFileFindingsIgnoreReservedNamesAboveTheScanRoot covers the file-located kinds (SAST, misconfig,
// secret) on the same roots: each finding in a root-level file keeps production scope and the gate fails.
func TestScanFileFindingsIgnoreReservedNamesAboveTheScanRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	for _, rel := range e2eProjects {
		t.Run(rel, func(t *testing.T) {
			work := t.TempDir()
			project := filepath.Join(work, filepath.FromSlash(rel))
			writeFileFindingProject(t, project)
			code, findings := scanGate(t, bin, work, project, osvSrv.URL)
			if code != exitGate {
				t.Fatalf("scan of %s: exit %d, want %d (gate)\nfindings: %+v", rel, code, exitGate, findings)
			}
			kinds := map[string]bool{}
			for _, f := range findings {
				kinds[f.Kind] = true
				if f.Scope != "production" {
					t.Errorf("%s finding %q scope = %q, want production", f.Kind, f.Title, f.Scope)
				}
			}
			for _, k := range []string{"sast", "misconfig", "secret"} {
				if !kinds[k] {
					t.Errorf("no %s finding in the report: %+v", k, findings)
				}
			}
		})
	}
}
