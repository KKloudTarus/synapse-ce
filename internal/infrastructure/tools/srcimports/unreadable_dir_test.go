package srcimports

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/srcreach"
)

// closeDirectory makes a directory unreadable until the test ends.
func closeDirectory(t *testing.T, root, name string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the directory stays readable")
	}
	dir := filepath.Join(root, filepath.FromSlash(name))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) // #nosec G302 -- lets the test remove its own directory
}

// A directory that nobody could read may hold the only import of a package. The analysis gives no verdict then.
func TestAnUnreadableDirectoryIsNoProofOfAbsence(t *testing.T) {
	languages := map[string]struct {
		scanner        ports.SourceImportScanner
		candidates     func(string) []string
		purlType, pkg  string
		manifest, deps string
		file, body     string
	}{
		"ruby": {NewRubyScanner(), RubyCandidates, "gem", "nokogiri", "Gemfile", "gem 'nokogiri'\n", "app.rb", "require 'json'\n"},
		"php":  {NewPHPScanner(), PHPCandidates, "composer", "acme/unused", "composer.json", `{"require":{"acme/unused":"^1"}}`, "app.php", "<?php\nuse Monolog\\Logger;\n"},
		"rust": {NewRustScanner(), RustCandidates, "cargo", "openssl", "Cargo.toml", "[dependencies]\nopenssl = \"0.10\"\nserde = \"1\"\n", "main.rs", "use serde::Serialize;\n"},
	}
	for language, l := range languages {
		for _, tc := range []struct {
			closed  string
			verdict bool
		}{{".tools", false}, {".tools/private", false}, {"src/private", false}, {"vendor/private", true}, {".git/objects", true}} {
			t.Run(language+"/"+tc.closed, func(t *testing.T) {
				root := t.TempDir()
				writeFile(t, filepath.Join(root, l.manifest), l.deps)
				writeFile(t, filepath.Join(root, l.file), l.body)
				if language == "php" {
					writeFile(t, filepath.Join(root, "composer.lock"), unusedLock)
				}
				if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(tc.closed)), 0o700); err != nil {
					t.Fatal(err)
				}
				analyzer, err := srcreach.New(l.scanner, l.candidates, func(ctx context.Context, dir string) (map[string]bool, bool) {
					return DirectDependencies(ctx, dir, l.purlType)
				})
				if err != nil {
					t.Fatal(err)
				}
				got, err := analyzer.Analyze(t.Context(), root, []string{l.pkg})
				if err != nil || len(got.Results) != 1 || got.Results[0].Reachable {
					t.Fatalf("an empty readable directory changed the result: %+v, %v", got, err)
				}
				closeDirectory(t, root, tc.closed)
				if got, err = analyzer.Analyze(t.Context(), root, []string{l.pkg}); (err == nil) != tc.verdict {
					t.Fatalf("analysis = %+v, %v, want a verdict: %t", got, err, tc.verdict)
				}
			})
		}
	}
}

// The symbol scan of C and C++ reports the same limit. .NET keeps bin exempt, but reads generated source in obj.
func TestAnUnreadableExcludedDirectoryMakesTheScanPartial(t *testing.T) {
	complete := map[string]func(t *testing.T, root string) bool{
		"c++": func(t *testing.T, root string) bool {
			writeFile(t, filepath.Join(root, "a.cpp"), "int a;\n")
			_, _, complete, err := NewCppSymbolScanner().ScanSymbolRefsWithCoverage(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			return complete
		},
		".net": func(t *testing.T, root string) bool {
			writeFile(t, filepath.Join(root, "a.csproj"), "<Project />")
			writeFile(t, filepath.Join(root, "a.cs"), "using Newtonsoft.Json;\nclass A {}\n")
			graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			return graph.Complete()
		},
	}
	for _, tc := range []struct {
		language, closed string
		want             bool
	}{
		{"c++", "out", false}, {"c++", "out/private", false}, {"c++", "vendor", true},
		{".net", ".tools", false}, {".net", "bin/Release", true}, {".net", "obj", false}, {".net", "obj/Debug", false},
	} {
		t.Run(tc.language+"/"+tc.closed, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(tc.closed)), 0o700); err != nil {
				t.Fatal(err)
			}
			if !complete[tc.language](t, root) {
				t.Fatal("an empty readable directory made the scan partial")
			}
			closeDirectory(t, root, tc.closed)
			if got := complete[tc.language](t, root); got != tc.want {
				t.Fatalf("complete = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestUnreadableProjectRootOnSecondPassMakesCoveragePartial(t *testing.T) {
	out := newScanAccumulator()
	NewDotNetScanner().observeProjectImports(t.Context(), filepath.Join(t.TempDir(), "removed"), out, newOwnPackages("absent", defaultScanLimits()))
	if out.graph().Complete() {
		t.Fatal("missing project directory reported as complete")
	}
}
