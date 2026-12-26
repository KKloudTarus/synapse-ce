package jsimports_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsresolve"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/jsreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.JSImportScanner = (*jsimports.Scanner)(nil)

func write(t *testing.T, file, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// TestScannerGraphIsAcceptedByTheResolver is the load-bearing contract between phase R1 (this scanner)
// and phase R2 (jsresolve.Resolver). The resolver REFUSES an internally inconsistent graph — in
// particular an unresolved relative edge with no matching coverage issue at the same line — so this test
// proves the scanner's coverage attribution satisfies the resolver rather than merely looking plausible.
func TestScannerGraphIsAcceptedByTheResolver(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	write(t, filepath.Join(root, "package.json"), `{"name":"app","version":"1.0.0","workspaces":["packages/*"]}`)
	write(t, filepath.Join(root, "packages", "shared", "package.json"), `{"name":"@workspace/shared","version":"0.1.0"}`)
	write(t, filepath.Join(root, "packages", "shared", "src", "index.ts"), `export const shared = 1;`)
	write(t, filepath.Join(root, "src", "index.ts"), `
import lodash from "lodash";
import * as fs from "node:fs";
import path from "path";
import { shared } from "@workspace/shared";
import { local } from "./local";
import type { T } from "some-types";
export * from "./reexported";
const cjs = require("commonjs-pkg");
await import("dynamic-pkg");
import missing from "./absent";
require(computed);
`)
	write(t, filepath.Join(root, "src", "local.ts"), `export const local = 1;`)
	write(t, filepath.Join(root, "src", "reexported.ts"), `export const re = 1;`)

	graph, err := jsimports.New().Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	// The resolver validates the graph shape and errors on an inconsistency.
	result, err := jsresolve.NewResolver().Resolve(context.Background(), root, graph, nil)
	if err != nil {
		t.Fatalf("resolver rejected the scanner graph: %v", err)
	}

	byStatus := map[jsresolution.Status][]string{}
	for _, imp := range result.Imports {
		byStatus[imp.Status] = append(byStatus[imp.Status], imp.Specifier)
	}

	// Node built-ins must never be mistaken for npm dependencies.
	assertContains(t, byStatus[jsresolution.StatusBuiltin], "node:fs")
	assertContains(t, byStatus[jsresolution.StatusBuiltin], "path")
	// A first-party workspace package must never be classified as a third-party component. With no SBOM
	// supplied the resolver cannot rule out a same-named registry package, so it reports AMBIGUOUS with
	// a reason; what this test locks is that it is never silently a component.
	assertContains(t, byStatus[jsresolution.StatusAmbiguous], "@workspace/shared")
	if contains(byStatus[jsresolution.StatusComponent], "@workspace/shared") {
		t.Error("a local workspace package must never resolve to a third-party component")
	}
	// Third-party specifiers stay unresolved here because no SBOM was supplied, so nothing can be
	// correlated. What matters is that they are explicit, never silently dropped.
	for _, specifier := range []string{"lodash", "some-types", "commonjs-pkg", "dynamic-pkg"} {
		if !containsAny(byStatus, specifier) {
			t.Errorf("specifier %q disappeared from resolution output", specifier)
		}
	}

	// The unobservable computed require and the unresolved relative import must both leave the
	// combined result incomplete, so no analyzer can draw a negative conclusion from this graph.
	if result.Complete {
		t.Fatal("a graph containing a computed require and an unresolved relative import must not be complete")
	}
	if len(result.GraphCoverage) == 0 {
		t.Fatal("scanner coverage issues must survive into the resolver result")
	}
}

// TestScannerCleanProjectYieldsCompleteResolution proves the converse: a fully observable project
// produces no coverage issues, which is the precondition for any later negative reachability proof.
func TestScannerCleanProjectYieldsCompleteResolution(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	write(t, filepath.Join(root, "package.json"), `{"name":"clean","version":"1.0.0"}`)
	write(t, filepath.Join(root, "src", "index.ts"), "import * as fs from \"node:fs\";\nimport { helper } from \"./helper\";\nexport const run = () => helper(fs);\n")
	write(t, filepath.Join(root, "src", "helper.ts"), "export const helper = (x: unknown) => x;\n")

	graph, err := jsimports.New().Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(graph.Coverage) != 0 {
		t.Fatalf("a fully observable project must produce no coverage issues, got %+v", graph.Coverage)
	}

	result, err := jsresolve.NewResolver().Resolve(context.Background(), root, graph, nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !result.Complete {
		t.Fatalf("expected complete resolution for a clean project, got coverage %+v", result.Coverage)
	}
}

func assertContains(t *testing.T, values []string, want string) {
	t.Helper()
	if !contains(values, want) {
		t.Errorf("expected %q among %v", want, values)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsAny(byStatus map[jsresolution.Status][]string, want string) bool {
	for _, values := range byStatus {
		for _, value := range values {
			if value == want {
				return true
			}
		}
	}
	return false
}

type fixedSBOM []sbom.Component

func (c fixedSBOM) SBOMFor(context.Context, string) (*sbom.SBOM, error) {
	return &sbom.SBOM{Components: c}, nil
}

// The files that make a scan partial do so in an excluded directory too, and then no package is "not imported".
func TestExcludedDirectoriesHideNoSource(t *testing.T) {
	for _, tc := range []struct {
		file, body string // body is a link target when it starts with "->"
		verdict    bool
	}{
		{".vitepress/theme/Layout.vue", "<script setup>import x from 'left-pad'</script>", false},
		{".storybook/preview.mdx", "import x from 'left-pad'", false},
		{".bin/cli", "#!/usr/bin/env node\nrequire('left-pad')", false},
		{".tools/x.ts", "import x from 'left-pad'", false},
		{"dist/shared", "->../src", false},
		{".bin/notes", "no script", true},
		{".cache/data.json", "{}", true},
		{".cache/node_modules/pkg/README.md", "# pkg", true},
		{"dist/logo.svg", "<svg/>", true},
		{"dist/index.html", "<p>the scan searches a page for package names elsewhere</p>", true},
		{"node_modules/other/index.js", "require('left-pad')", true},
		{".cache/node_modules/other/readme.md", "ignored dependency", true},
		{".cache/node_modules/other/index.js", "require('left-pad')", true},
		{".cache/first-party/index.js", "require('left-pad')", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			write(t, filepath.Join(root, "package.json"), `{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}`)
			write(t, filepath.Join(root, "src", "index.ts"), "export const a = 1;\n")
			file := filepath.Join(root, filepath.FromSlash(tc.file))
			if target, link := strings.CutPrefix(tc.body, "->"); link {
				if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.Symlink(target, file)); err != nil {
					t.Skipf("symlinks are not available: %v", err)
				}
			} else {
				write(t, file, tc.body)
			}
			analyzer, err := jsreach.New(jsimports.NewWithPackageMentions(), jsresolve.NewResolver(), fixedSBOM{{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0"}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := analyzer.Analyze(t.Context(), root, []string{"pkg:npm/left-pad@1.3.0"})
			if (err == nil) != tc.verdict || tc.verdict && (len(got.Results) != 1 || got.Results[0].Reachable) {
				t.Fatalf("got %+v, %v, want a verdict: %t", got, err, tc.verdict)
			}
		})
	}
}
