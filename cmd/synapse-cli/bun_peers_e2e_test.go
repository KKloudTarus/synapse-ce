package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestBunPeerCoverageAcrossCLIOutputModes(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	for _, tc := range []struct {
		name, workspace, target, optional string
		want                              sbom.BunPeerCoverage
		registry                          bool
		partial                           bool // dependency resolution partial, so --require-complete fails
	}{
		{name: "required absent", want: sbom.BunPeerCoverage{MissingRequired: 1}, partial: true},
		{name: "optional absent", optional: `,"optionalPeers":["helper"]`, want: sbom.BunPeerCoverage{MissingOptional: 1}},
		{name: "workspace supplied", workspace: `,"packages/helper":{"name":"helper","version":"1.0.0"}`, target: `,"helper":["helper@workspace:packages/helper"]`, want: sbom.BunPeerCoverage{Workspace: 1}},
		{name: "registry supplied", target: `,"helper":["helper@1.0.0"]`, registry: true},
		{name: "workspace incompatible", workspace: `,"packages/helper":{"name":"helper","version":"2.0.0"}`, target: `,"helper":["helper@workspace:packages/helper"]`, want: sbom.BunPeerCoverage{MissingRequired: 1}, partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, project := t.TempDir(), t.TempDir()
			lock := fmt.Sprintf(`{"lockfileVersion":2,"workspaces":{"":{"name":"app"}%s},"packages":{"consumer":["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}%s}]%s}}`, tc.workspace, tc.optional, tc.target)
			if err := os.WriteFile(filepath.Join(project, "bun.lock"), []byte(lock), 0o600); err != nil {
				t.Fatal(err)
			}
			wantComponents := 1
			if tc.registry {
				wantComponents = 2
			}
			for _, format := range []string{"", "--json", "--sbom"} {
				for _, strict := range []bool{false, true} {
					var args []string
					if format != "" {
						args = append(args, format)
					}
					if strict {
						args = append(args, "--require-complete")
					}
					out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
					if (code != 0) != (strict && tc.partial) {
						t.Fatalf("%v: exit %d; stderr: %s", args, code, stderr)
					}
					diagnostic := tc.want.Diagnostic()
					stdoutDiagnostic := strings.Contains(string(out), "Bun peer dependencies:")
					stderrDiagnostic := strings.Contains(stderr, "Bun peer dependencies:")
					if stdoutDiagnostic != (diagnostic != "" && format != "--sbom") || stderrDiagnostic != (diagnostic != "" && format != "") {
						t.Fatalf("%v: unexpected diagnostic placement in stdout or stderr", args)
					}
					if format == "--sbom" && stderrDiagnostic && strings.Count(stderr, "Bun peer dependencies:") != 1 {
						t.Fatalf("%v: duplicate Bun peer diagnostic on stderr: %s", args, stderr)
					}
					if diagnostic != "" && !strings.Contains(string(out)+stderr, diagnostic) {
						t.Fatalf("%v: expected %q in output", args, diagnostic)
					}
					switch format {
					case "--json":
						var report scauc.ScanResult
						if err := json.Unmarshal(out, &report); err != nil {
							t.Fatal(err)
						}
						if report.SBOM == nil || len(report.SBOM.Components) != wantComponents || len(report.ComponentLicenses) != wantComponents || !report.Completeness.Confident {
							t.Fatalf("%v: pinned inventory or license results were lost", args)
						}
						got := report.SBOM.BunPeers
						if (got == nil && diagnostic != "") || (got != nil && *got != tc.want) {
							t.Fatalf("%v: peer coverage = %+v, want %+v", args, got, tc.want)
						}
						wantCoverage := scanrun.CoverageComplete
						if tc.partial {
							wantCoverage = scanrun.CoveragePartial
						}
						if !slices.ContainsFunc(report.EngineOutcomes, func(o scanrun.EngineOutcome) bool {
							return o.Engine == "dependency_resolution" && o.Required && o.Coverage == wantCoverage
						}) || (len(report.SBOM.Dependencies) == 1) != tc.registry {
							t.Fatalf("%v: graph or dependency resolution outcome differs: %v", args, report.EngineOutcomes)
						}
					case "--sbom":
						if got := cycloneDXLicensePairs(t, out); len(got) != wantComponents {
							t.Fatalf("%v: CycloneDX inventory = %v", args, got)
						}
						var doc struct {
							Dependencies []struct {
								Ref       string
								DependsOn []string
							}
						}
						if err := json.Unmarshal(out, &doc); err != nil {
							t.Fatal(err)
						}
						if slices.ContainsFunc(doc.Dependencies, func(d struct {
							Ref       string
							DependsOn []string
						}) bool {
							return d.Ref == "pkg:npm/consumer@1.0.0" && slices.Equal(d.DependsOn, []string{"pkg:npm/helper@1.0.0"})
						}) != tc.registry {
							t.Fatalf("%v: unexpected CycloneDX links: %v", args, doc.Dependencies)
						}
					default:
						if !strings.Contains(string(out), fmt.Sprintf("components: %d", wantComponents)) {
							t.Fatalf("%v: text output omitted the inventory count", args)
						}
					}
				}
			}
		})
	}
}
