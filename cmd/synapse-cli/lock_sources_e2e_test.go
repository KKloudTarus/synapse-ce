package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const lockSourceLocator = "https://kit-user:kit-secret@git.example.com/arch-kit.git?ticket=kit-query"

// TestOfflineLockSourcesDisclosed runs Gemfile.lock and Pipfile.lock packages from outside the registry
// through the real CLI in every output format with and without --require-complete.
func TestOfflineLockSourcesDisclosed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	gem := func(section string) string {
		return section + "  specs:\n    arch-kit (1.2.3)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    first-kit (1.0.0)\n\nDEPENDENCIES\n  arch-kit!\n  first-kit\n"
	}
	pip := func(source string) string {
		return `{"_meta": {}, "default": {"first-kit": {"version": "==1.0.0"}}, "develop": {"arch-kit": {` + source + `, "version": "==1.2.3"}}}`
	}
	const git = " requires arch-kit from a git source, which the inventory does not list"
	const path = " requires arch-kit from a path that this scan does not read, which the inventory does not list"
	const folder = " takes these packages from folders of the scanned project, which the inventory does not list: arch-kit"
	for _, tc := range []struct {
		name, lock, content, warning string
		partial                      bool
	}{
		{"gem git", "Gemfile.lock", gem("GIT\n  remote: " + lockSourceLocator + "\n"), git, true},
		{"gem outside path", "Gemfile.lock", gem("PATH\n  remote: ../../kit-secret\n"), path, true},
		{"gem scanned folder", "Gemfile.lock", gem("PATH\n  remote: engine\n"), folder, false},
		{"gem project", "Gemfile.lock", gem("PATH\n  remote: .\n"), "", false},
		{"pipenv git", "Pipfile.lock", pip(`"git": "` + lockSourceLocator + `"`), git, true},
		{"pipenv outside path", "Pipfile.lock", pip(`"path": "../../kit-secret"`), path, true},
		{"pipenv scanned folder", "Pipfile.lock", pip(`"path": "./engine"`), folder, false},
		{"pipenv project", "Pipfile.lock", pip(`"editable": true, "path": "."`), "", false},
	} {
		project := filepath.Join(work, tc.name)
		writeMembershipFiles(t, project, map[string]string{tc.lock: tc.content, "engine/README.md": "engine\n"})
		var want []string
		if tc.warning != "" {
			want = []string{tc.lock + tc.warning}
		}
		for _, format := range []string{"", "--json", "--sbom"} {
			for _, strict := range []bool{false, true} {
				var args []string
				if format != "" {
					args = append(args, format)
				}
				wantCode := 0
				if strict {
					args = append(args, "--require-complete")
					if tc.partial {
						wantCode = exitGate
					}
				}
				t.Run(strings.Join(append([]string{tc.name}, args...), " "), func(t *testing.T) {
					out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
					if code != wantCode {
						t.Fatalf("exit %d, want %d (stderr %d bytes)", code, wantCode, len(stderr))
					}
					for _, part := range []string{"kit-user", "kit-secret", "kit-query", "git.example.com"} {
						if strings.Contains(string(out), part) || strings.Contains(stderr, part) {
							t.Errorf("the output contains the locator part %q", part)
						}
					}
					shown := stderr
					if format == "" {
						shown = string(out)
					}
					if got := strings.Count(shown, "which the inventory does not list"); got != len(want) || (len(want) > 0 && !strings.Contains(shown, want[0])) {
						t.Errorf("disclosures = %d, want %q", got, want)
					}
					switch format {
					case "--json":
						var report pnpmNativeReport
						if err := json.Unmarshal(out, &report); err != nil {
							t.Fatalf("decode --json report: %v", err)
						}
						var stored struct {
							SourceWarnings []string `json:"source_warnings"`
						}
						if err := json.Unmarshal(out, &stored); err != nil {
							t.Fatal(err)
						}
						if !slices.Equal(stored.SourceWarnings, want) {
							t.Errorf("source_warnings = %q, want %q", stored.SourceWarnings, want)
						}
						outcome := pnpmOutcome{Engine: "dependency_resolution", Execution: "completed", Coverage: "complete", Required: true}
						if tc.partial {
							outcome.Coverage, outcome.Reason = "partial", "dependency_unresolved"
						}
						if got, _ := pnpmOutcomeOf(report, "dependency_resolution"); got != outcome {
							t.Errorf("dependency_resolution = %+v, want %+v", got, outcome)
						}
						if got := pnpmComponentPairs(report.SBOM.Components); !slices.Equal(got, []string{"first-kit@1.0.0"}) {
							t.Errorf("components = %v, want only first-kit", got)
						}
					case "--sbom":
						if got := pnpmCDXComponents(decodePnpmCDX(t, out)); !slices.Equal(got, []string{"first-kit@1.0.0"}) {
							t.Errorf("CycloneDX components = %v, want only first-kit", got)
						}
					}
				})
			}
		}
	}
}
