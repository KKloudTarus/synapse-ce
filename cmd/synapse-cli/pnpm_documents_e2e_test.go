package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestOfflinePnpmTwoDocumentLock scans a lock that pnpm 12 wrote for a project with a packageManager field and
// a config dependency. The project's packages are listed, and a lock without a usable project document is
// never complete.
func TestOfflinePnpmTwoDocumentLock(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	content, err := os.ReadFile("../../internal/infrastructure/tools/ownsbom/testdata/pnpm/two-documents.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lock := string(content)
	tooling, project, ok := strings.Cut(lock, "\n---\n")
	if !ok {
		t.Fatal("the lock has one document")
	}
	projectPackages := []string{"debug@4.4.3", "ms@2.0.0", "ms@2.1.3"}
	bin := buildCLI(t)
	work := t.TempDir()
	for _, tc := range []struct {
		name, lock, execution, coverage, warning string
		project                                  []string
	}{
		{"two documents", lock, "completed", "complete", "", projectPackages},
		{"project document alone", project, "completed", "complete", "", projectPackages},
		{"no project document", tooling + "\n", "completed", "partial", "pnpm-lock.yaml does not end with the project's document", nil},
		{"unknown project version", tooling + "\n---\n" + strings.Replace(project, "9.0", "99.0", 1), "completed", "partial",
			"pnpm-lock.yaml has a lockfileVersion this parser does not know", projectPackages},
		{"broken project document", lock + "  broken: [\n", "not_run", "unknown", "SBOM generation did not run", nil},
	} {
		dir := t.TempDir()
		writePnpmProject(t, dir, tc.lock)
		for _, format := range []string{"", "--json", "--sbom"} {
			t.Run(tc.name+" "+format, func(t *testing.T) {
				args := []string{"--require-complete"}
				if format != "" {
					args = append(args, format)
				}
				wantCode := exitGate
				if tc.coverage == "complete" {
					wantCode = 0
				}
				out, stderr, code := runOfflineLicenseScan(t, bin, work, dir, "", args...)
				if code != wantCode {
					t.Fatalf("exit %d, want %d\nstderr: %.2000s", code, wantCode, stderr)
				}
				var listed []string
				switch format {
				case "":
					if !strings.Contains(string(out), tc.warning) {
						t.Errorf("the report lacks %q", tc.warning)
					}
					return
				case "--json":
					var report pnpmNativeReport
					if err := json.Unmarshal(out, &report); err != nil {
						t.Fatal(err)
					}
					if got, _ := pnpmOutcomeOf(report, "dependency_resolution"); got.Execution != tc.execution || got.Coverage != tc.coverage {
						t.Errorf("dependency_resolution = %+v, want %s and %s", got, tc.execution, tc.coverage)
					}
					listed = pnpmComponentPairs(report.SBOM.Components)
				case "--sbom":
					listed = pnpmCDXComponents(decodePnpmCDX(t, out))
				}
				if !strings.Contains(stderr, tc.warning) {
					t.Errorf("stderr lacks %q", tc.warning)
				}
				got := slices.DeleteFunc(slices.Clone(listed), func(c string) bool {
					return strings.HasPrefix(c, "pnpm@") || strings.HasPrefix(c, "@pnpm/")
				})
				if !slices.Equal(got, tc.project) {
					t.Errorf("project packages %v, want %v", got, tc.project)
				}
				if tc.name == "two documents" && (len(listed) != 21 || !slices.Contains(listed, "@pnpm/types@1001.3.0") || !slices.Contains(listed, "pnpm@12.30.1")) {
					t.Errorf("%d packages, want the project's 3 and pnpm's 18: %v", len(listed), listed)
				}
			})
		}
	}
}
