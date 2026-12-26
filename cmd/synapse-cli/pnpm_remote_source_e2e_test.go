package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pnpmTarballLocator = "https://kit-user:kit-secret@10.0.0.5/arch-kit-1.2.3.tgz?ticket=kit-query"
	pnpmGitLocator     = "https://codeload.github.com/example/arch-kit/tar.gz/1d7e288222b53a0cab90a331f1865220ec29560c"
	pnpmRemoteWarning  = "pnpm-lock.yaml requires arch-kit from a remote tarball or git source, which the inventory does not list"
)

// pnpmRemoteLock declares first-kit from the registry and arch-kit in the given group and version.
func pnpmRemoteLock(group, specifier, version string) string {
	return `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: 1.0.0, version: 1.0.0}
    ` + group + `:
      arch-kit: {specifier: '` + specifier + `', version: '` + version + `'}

packages:
  'arch-kit@` + version + `':
    resolution: {tarball: ` + version + `}
    version: 1.2.3
  first-kit@1.0.0: {}

snapshots:
  'arch-kit@` + version + `': {}
  first-kit@1.0.0: {}
`
}

// TestOfflinePnpmRemoteSourceDisclosed runs required tarball and git dependencies, and the references that
// need no disclosure, through the real CLI in every output format with and without --require-complete.
func TestOfflinePnpmRemoteSourceDisclosed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	const link = "      arch-kit: {specifier: 'workspace:*', version: 'link:../arch-kit'}\n"
	for _, tc := range []struct {
		name, lock string
		partial    bool
	}{
		{"tarball", pnpmRemoteLock("devDependencies", pnpmTarballLocator, pnpmTarballLocator), true},
		{"git", pnpmRemoteLock("devDependencies", "github:example/arch-kit#v1.2.3", pnpmGitLocator), true},
		{"optional", pnpmRemoteLock("optionalDependencies", pnpmTarballLocator, pnpmTarballLocator), false},
		{"file", pnpmRemoteLock("devDependencies", "file:arch-kit.tgz", "file:arch-kit.tgz"), false},
		{"workspace", strings.Replace(registryPnpmLock, "    dependencies:\n", "    dependencies:\n"+link, 1), false},
		{"registry", registryPnpmLock, false},
	} {
		project := filepath.Join(work, tc.name)
		writePnpmProject(t, project, tc.lock)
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
					for _, part := range []string{"kit-user", "kit-secret", "kit-query", "10.0.0.5", "codeload", "1d7e288222b53a0c"} {
						if strings.Contains(string(out), part) || strings.Contains(stderr, part) {
							t.Errorf("the output contains the locator part %q", part)
						}
					}
					// The text report carries the warning; the machine formats keep it on stderr.
					shown := stderr
					if format == "" {
						shown = string(out)
					}
					if got := strings.Contains(shown, pnpmRemoteWarning); got != tc.partial {
						t.Errorf("warning shown = %v, want %v", got, tc.partial)
					}
					switch format {
					case "--json":
						var report pnpmNativeReport
						if err := json.Unmarshal(out, &report); err != nil {
							t.Fatalf("decode --json report: %v", err)
						}
						want := pnpmOutcome{Engine: "dependency_resolution", Execution: "completed", Coverage: "complete", Required: true}
						if tc.partial {
							want.Coverage, want.Reason = "partial", "dependency_unresolved"
						}
						if got, _ := pnpmOutcomeOf(report, "dependency_resolution"); got != want {
							t.Errorf("dependency_resolution = %+v, want %+v", got, want)
						}
						if got := pnpmComponentPairs(report.SBOM.Components); !slices.Equal(got, []string{"first-kit@1.0.0"}) {
							t.Errorf("components = %d, want only first-kit", len(got))
						}
					case "--sbom":
						if got := pnpmCDXComponents(decodePnpmCDX(t, out)); !slices.Equal(got, []string{"first-kit@1.0.0"}) {
							t.Errorf("CycloneDX components = %d, want only first-kit", len(got))
						}
					}
				})
			}
		}
	}
}

const registryPnpmLock = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      first-kit: {specifier: 1.0.0, version: 1.0.0}

packages:
  first-kit@1.0.0: {}

snapshots:
  first-kit@1.0.0: {}
`
