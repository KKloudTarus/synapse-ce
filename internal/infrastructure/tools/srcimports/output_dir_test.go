package srcimports

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/srcreach"
)

// A directory is build output because of where it is. The only import of a package is found in a directory that is
// merely named like one, and real output beside a manifest still allows a verdict.
func TestADirectoryNameIsNoProofOfBuildOutput(t *testing.T) {
	languages := map[string]struct {
		scanner       ports.SourceImportScanner
		candidates    func(string) []string
		purlType, pkg string
		project       map[string]string
		use           string
		source        []string // read, so the package is reachable
		output        []string // left out, and the scan stays complete
		partial       []string // left out, and the scan says so
	}{
		"ruby": {
			NewRubyScanner(), RubyCandidates, "gem", "nokogiri",
			map[string]string{"Gemfile": "gem 'nokogiri'\n", "app.rb": "require 'json'\n", "engine/engine.gemspec": "# spec\n"},
			"require 'nokogiri'\n",
			[]string{"lib/log/x.rb", "lib/tmp/x.rb", "coverage/x.rb", "lib/vendor/x.rb"},
			[]string{"log/x.rb", "tmp/cache/x.rb", "vendor/bundle/x.rb", "engine/tmp/x.rb", "lib/node_modules/x.rb", ".git/x.rb"},
			[]string{".tools/x.rb"},
		},
		"php": {
			NewPHPScanner(), PHPCandidates, "composer", "acme/unused",
			map[string]string{"composer.json": `{"require":{"acme/unused":"^1"}}`, "composer.lock": unusedLock, "app.php": "<?php\nuse Monolog\\Logger;\n"},
			"<?php\nuse Acme\\Unused\\Client;\n",
			[]string{"cache/x.php", "src/cache/x.php", "src/var/x.php", "src/vendor/x.php"},
			[]string{"var/cache/x.php", "vendor/acme/x.php"},
			[]string{".tools/x.php"},
		},
		"rust": {
			NewRustScanner(), RustCandidates, "cargo", "openssl",
			map[string]string{"Cargo.toml": "[dependencies]\nopenssl = \"0.10\"\nserde = \"1\"\n", "src/main.rs": "use serde::Serialize;\n", "crates/a/Cargo.toml": "[package]\n"},
			"use openssl::ssl;\n",
			[]string{"src/target/mod.rs", "src/vendor/mod.rs"},
			[]string{"target/debug/build/x.rs", "crates/a/target/x.rs", "vendor/openssl/lib.rs"},
			[]string{".tools/x.rs"},
		},
		".net": {
			NewDotNetScanner(), DotNetCandidates, "nuget", "Dapper",
			map[string]string{
				"App.sln":                              "",
				"app/a.csproj":                         `<Project><ItemGroup><PackageReference Include="Dapper" /></ItemGroup></Project>`,
				"app/a.cs":                             "using System.Text;\nclass A {}\n",
				"packages/Dapper.2.0/Dapper.2.0.nupkg": "",
				"packages/Own/Own.csproj":              "<Project />",
				"packages/Own/Own.1.0.0.nupkg":         "",
				"packages/Own/tests/feed/A.1.0.nupkg":  "",
				"packages/Set/Set.1.0.0.nupkg":         "",
				"packages/Plain/Plain.nupkg":           "",
				"packages/Plain/src/Plain.csproj":      "<Project />",
				"packages/Set/src/Set.csproj":          "<Project />",
				"packages/dapper/2.0/dapper.2.0.nupkg": "",
				"app/Data/fake.csproj/notes.txt":       "",
			},
			"using Dapper;\nclass B {}\n",
			[]string{"app/Data/bin/x.cs", "app/Data/obj/x.cs", "bin/Tool/x.cs", "TestResults/x.cs", "packages/Own/x.cs", "packages/Own/tests/feed/x.cs", "packages/Set/src/x.cs", "packages/Plain/src/x.cs", "app/obj/Debug/x.cs"},
			[]string{"app/bin/Release/x.cs", "packages/Dapper.2.0/contentFiles/x.cs", "packages/dapper/2.0/src/x.cs"},
			[]string{".tools/x.cs", "app/Data/.vs/x.cs"},
		},
	}
	for language, l := range languages {
		check := func(file string, verdict, reachable bool) {
			t.Run(language+"/"+file, func(t *testing.T) {
				root := t.TempDir()
				for name, body := range l.project {
					writeFile(t, filepath.Join(root, filepath.FromSlash(name)), body)
				}
				writeFile(t, filepath.Join(root, filepath.FromSlash(file)), l.use)
				analyzer, err := srcreach.New(l.scanner, l.candidates, func(ctx context.Context, dir string) (map[string]bool, bool) {
					return DirectDependencies(ctx, dir, l.purlType)
				})
				if err != nil {
					t.Fatal(err)
				}
				got, err := analyzer.Analyze(t.Context(), root, []string{l.pkg})
				if (err == nil) != verdict || verdict && (len(got.Results) != 1 || got.Results[0].Reachable != reachable) {
					t.Fatalf("got %+v, %v, want a verdict: %t, reachable: %t", got, err, verdict, reachable)
				}
			})
		}
		for _, file := range l.source {
			check(file, true, true)
		}
		for _, file := range l.output {
			check(file, true, false)
		}
		for _, file := range l.partial {
			check(file, false, false)
		}
	}
}

// A project file in packages/ itself owns the directories below it, also one that looks like an unpacked package.
func TestAProjectInPackagesOwnsWhatIsBelow(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "packages", "App.csproj"), "<Project />")
	writeFile(t, filepath.Join(root, "packages", "Lib.1.0", "Lib.1.0.nupkg"), "")
	writeFile(t, filepath.Join(root, "packages", "Lib.1.0", "Lib.cs"), "using Dapper;\nclass B {}\n")
	graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
	if err != nil || !contains(graph.ImportedPackages, "dapper") {
		t.Fatalf("graph = %+v, %v, want dapper", graph, err)
	}
}

// A project that a repository keeps under packages/ declares its dependencies and global usings like any other.
func TestAProjectUnderPackagesIsRead(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "App.sln"), "")
	writeFile(t, filepath.Join(root, "packages", "own", "own.csproj"), `<Project><ItemGroup><PackageReference Include="Dapper" /><Using Include="Dapper" /></ItemGroup></Project>`)
	writeFile(t, filepath.Join(root, "packages", "own", "a.cs"), "using System.Text;\nclass A {}\n")
	writeFile(t, filepath.Join(root, ".vs", "Tool.csproj"), `<Project><ItemGroup><PackageReference Include="Hidden" /></ItemGroup></Project>`)
	if deps, ok := DirectDependencies(t.Context(), root, "nuget"); !ok || !deps["dapper"] || deps["hidden"] {
		t.Fatalf("dependencies = %v, %t", deps, ok)
	}
	graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
	if err != nil || !contains(graph.ImportedPackages, "dapper") {
		t.Fatalf("graph = %+v, %v, want the global using", graph, err)
	}
}

// The source of a package that the repository builds itself is no use of that package. What the source imports counts,
// and so does the namespace when the project can use another package through it.
func TestAPackageDoesNotUseItself(t *testing.T) {
	project := func(rest string) string {
		return `<Project><PropertyGroup><PackageId>Acme.A</PackageId></PropertyGroup>` + rest + `</Project>`
	}
	const reference = `<ItemGroup><PackageReference Include="Acme" /></ItemGroup>`
	for name, tc := range map[string]struct {
		file, project string
		extra         map[string]string
		used          bool
	}{
		"own namespace":         {"packages/A/src/a.cs", project(""), nil, false},
		"generated source":      {"packages/A/obj/a.cs", project(""), nil, false},
		"used by the app":       {"packages/A/src/a.cs", project(""), map[string]string{"app/use.cs": "using Acme.A;\n"}, true},
		"outside of packages":   {"A/a.cs", project(""), nil, true},
		"other package":         {"packages/A/a.cs", `<Project><PropertyGroup><PackageId>Acme.B</PackageId></PropertyGroup></Project>`, nil, true},
		"no package ID":         {"packages/A/a.cs", `<Project />`, nil, true},
		"ID in a comment":       {"packages/A/a.cs", `<Project><!-- <PackageId>Acme.A</PackageId> --></Project>`, nil, true},
		"references a package":  {"packages/A/a.cs", project(reference), nil, true},
		"imports a build file":  {"packages/A/a.cs", project(`<Import Project="../common.props" />`), nil, true},
		"inherits a reference":  {"packages/A/a.cs", project(""), map[string]string{"packages/Directory.Build.props": `<Project>` + reference + `</Project>`}, true},
		"lower case props":      {"packages/A/a.cs", project(""), map[string]string{"packages/directory.build.props": `<Project>` + reference + `</Project>`}, true},
		"other SDK":             {"packages/A/a.cs", strings.Replace(project(""), "<Project>", `<Project Sdk="Acme.Build.Sdk/1.0">`, 1), nil, true},
		"second SDK":            {"packages/A/a.cs", strings.Replace(project(""), "<Project>", `<Project Sdk="Microsoft.NET.Sdk;Acme.Build.Sdk/1.0">`, 1), nil, true},
		"Microsoft SDK":         {"packages/A/a.cs", strings.Replace(project(""), "<Project>", `<Project Sdk="Microsoft.NET.Sdk.Web">`, 1), nil, false},
		"SDK element":           {"packages/A/a.cs", project(`<Sdk Name="Acme.Build.Sdk" />`), nil, true},
		"central packages":      {"packages/A/a.cs", project(""), map[string]string{"Directory.Packages.props": `<Project />`}, true},
		"packages.config":       {"packages/A/a.cs", project(""), map[string]string{"packages/A/packages.config": `<packages />`}, true},
		"two projects together": {"packages/A/a.cs", project(""), map[string]string{"packages/A/b.csproj": `<Project>` + reference + `</Project>`}, true},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, body string) { writeFile(t, filepath.Join(root, filepath.FromSlash(name)), body) }
			write("app/app.csproj", `<Project><ItemGroup><PackageReference Include="Acme.A" /></ItemGroup></Project>`)
			write("app/p.cs", "using System.Text;\nclass P {}\n")
			dir, _, _ := strings.Cut(tc.file, "/a.cs")
			write(strings.TrimSuffix(strings.TrimSuffix(dir, "/src"), "/obj")+"/a.csproj", tc.project)
			write(tc.file, "namespace Acme.A;\nusing Dapper;\nclass A {}\n")
			for name, body := range tc.extra {
				write(name, body)
			}
			graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
			if err != nil || !graph.Complete() || contains(graph.ImportedPackages, "acme.a") != tc.used || !contains(graph.ImportedPackages, "dapper") {
				t.Fatalf("graph = %+v, %v, want acme.a: %t and dapper", graph, err, tc.used)
			}
		})
	}
}

// The scan reads no F#, and generated source that is a link is not followed, so neither allows a verdict.
func TestUnreadDotNetSourceMakesTheScanPartial(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a", "a.csproj"), "<Project />")
	writeFile(t, filepath.Join(root, "a", "a.cs"), "using System.Text;\nclass A {}\n")
	complete := func() bool {
		t.Helper()
		graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		return graph.Complete()
	}
	if !complete() {
		t.Fatal("a C# project is read completely")
	}
	for _, dir := range []string{"packages", ".build"} {
		project := filepath.Join(root, dir, "F", "F.fsproj")
		writeFile(t, project, "<Project />")
		if complete() {
			t.Fatalf("the F# project in %s was not reported", dir)
		}
		if err := os.Remove(project); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "a", "obj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../a.cs", filepath.Join(root, "a", "obj", "g.cs")); err != nil {
		t.Skip("symlinks are not available")
	}
	if complete() {
		t.Fatal("the link in obj/ was not reported")
	}
}

// Many small projects in one deep tree cost one listing per directory, and the build files above them are looked up
// once.
func TestDeepPackageProjectsAreCheckedOnce(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(append([]string{root, "packages"}, slices.Repeat([]string{"d"}, 60)...)...)
	for i := range 20 {
		dir := filepath.Join(deep, fmt.Sprintf("p%d", i))
		writeFile(t, filepath.Join(dir, "p.csproj"), `<Project><PropertyGroup><PackageId>Acme.A</PackageId></PropertyGroup></Project>`)
	}
	own := newOwnPackages(root, defaultScanLimits())
	defer own.close()
	for i := range 20 {
		p := "packages" + strings.Repeat("/d", 60) + fmt.Sprintf("/p%d/a.cs", i)
		if got := own.packageOf(p); got != "Acme.A" {
			t.Fatalf("packageOf(%s) = %q", p, got)
		}
	}
	if want := 20 + 62; len(own.inherits) != want {
		t.Fatalf("looked for build files in %d directories, want %d", len(own.inherits), want)
	}
}

// A link in an excluded directory is not followed, so it can hide source there as it can anywhere else.
func TestASymlinkInAnExcludedDirectoryMakesTheScanPartial(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Gemfile"), "gem 'nokogiri'\n")
	writeFile(t, filepath.Join(root, "app.rb"), "require 'json'\n")
	writeFile(t, filepath.Join(root, ".tools", "notes.txt"), "no source\n")
	if graph, err := NewRubyScanner().ScanImports(t.Context(), root); err != nil || !graph.Complete() {
		t.Fatalf("graph = %+v, %v, want a complete scan", graph, err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, ".tools", "ext")); err != nil {
		t.Skip("symlinks are not available")
	}
	if graph, err := NewRubyScanner().ScanImports(t.Context(), root); err != nil || graph.Complete() {
		t.Fatalf("graph = %+v, %v, want a partial scan", graph, err)
	}
}

// countingFS counts how often each directory is listed.
type countingFS struct {
	fstest.MapFS
	listed map[string]int
}

func (c countingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	c.listed[name]++
	return c.MapFS.ReadDir(name)
}

// Several output names in one project cost one listing of the project directory.
func TestTheProjectDirectoryIsListedOnce(t *testing.T) {
	fsys := countingFS{fstest.MapFS{"a/Gemfile": {}, "a/tmp/x.rb": {}, "a/log/x.rb": {}, "a/vendor/x.rb": {}, "b/tmp/x.rb": {}}, map[string]int{}}
	finder := newOutputFinder(rubySkip, fsys)
	for dir, want := range map[string]bool{"a/tmp": true, "a/log": true, "a/vendor": true, "a/lib": false, "b/tmp": false} {
		if got := finder.isOutput(dir); got != want {
			t.Errorf("isOutput(%s) = %t", dir, got)
		}
	}
	if len(fsys.listed) != 2 || fsys.listed["a"] != 1 || fsys.listed["b"] != 1 {
		t.Fatalf("listed %v, want each parent once", fsys.listed)
	}
}

func TestHiddenProjectDoesNotSupplyDependencies(t *testing.T) {
	for _, dir := range []string{".vs", ".idea", ".tools"} {
		t.Run(dir, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "main.cs"), "using Dapper;\n")
			writeFile(t, filepath.Join(root, dir, "hidden.csproj"), `<Project><ItemGroup><PackageReference Include="Dapper" /></ItemGroup></Project>`)
			deps, found := DirectDependencies(t.Context(), root, "nuget")
			if found || len(deps) != 0 {
				t.Fatalf("hidden project supplied dependencies %v, found %t", deps, found)
			}
			analyzer, err := srcreach.New(NewDotNetScanner(), DotNetCandidates, func(ctx context.Context, dir string) (map[string]bool, bool) {
				return DirectDependencies(ctx, dir, "nuget")
			})
			if err != nil {
				t.Fatal(err)
			}
			if result, err := analyzer.Analyze(t.Context(), root, []string{"Dapper"}); err == nil || result != nil {
				t.Fatalf("analysis = %+v, err %v, want no coverage", result, err)
			}
		})
	}
}

func TestCargoExplicitTargetInOutputIsIncomplete(t *testing.T) {
	for _, section := range []string{"[lib]", "[[bin]]", "[[example]]", "[[test]]", "[[bench]]"} {
		t.Run(section, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = \"app\"\n"+section+"\npath = \"target/lib.rs\"\n[dependencies]\nopenssl = \"1\"\n")
			writeFile(t, filepath.Join(root, "src", "main.rs"), "use serde::Serialize;\n")
			writeFile(t, filepath.Join(root, "target", "lib.rs"), "use openssl::ssl;\n")
			graph, err := NewRustScanner().ScanImports(t.Context(), root)
			if err != nil || graph.Complete() {
				t.Fatalf("graph = %+v, err %v, want incomplete", graph, err)
			}
		})
	}
}

func TestCargoLiteralPathInOutputIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Cargo.toml"), "[lib]\npath = 'target/lib.rs'\n")
	writeFile(t, filepath.Join(root, "src", "main.rs"), "use serde::Serialize;\n")
	writeFile(t, filepath.Join(root, "target", "lib.rs"), "use openssl::ssl;\n")
	graph, err := NewRustScanner().ScanImports(t.Context(), root)
	if err != nil || graph.Complete() {
		t.Fatalf("graph = %+v, err %v, want incomplete", graph, err)
	}
}

func TestCargoNormalPathsDoNotDegradeBuildOutput(t *testing.T) {
	for _, manifest := range []string{
		"[lib]\npath = \"src/lib.rs\"\n",
		"[dependencies]\nlocal = { path = \"../local\" }\n",
		"[lib]\npath = \"src/target.rs\"\n",
		"[dependencies]\ntarget = { path = \"../target-lib\" }\n",
		"[package]\ndescription = \"caf\\u00e9 \\x41\"\n# caf\\u00e9\n",
		"[target.'cfg(target_os = \"linux\")'.build-dependencies]\ncc = \"1\"\n",
	} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), manifest)
		writeFile(t, filepath.Join(root, "src", "lib.rs"), "use serde::Serialize;\n")
		writeFile(t, filepath.Join(root, "target", "generated.rs"), "use ignored::Type;\n")
		graph, err := NewRustScanner().ScanImports(t.Context(), root)
		if err != nil || !graph.Complete() {
			t.Fatalf("graph = %+v, err %v, want complete", graph, err)
		}
	}
}

func TestCargoBuildScriptInOutputIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = \"app\"\nbuild = \"target/build.rs\"\n")
	writeFile(t, filepath.Join(root, "src", "lib.rs"), "use serde::Serialize;\n")
	writeFile(t, filepath.Join(root, "target", "build.rs"), "use openssl::ssl;\n")
	graph, err := NewRustScanner().ScanImports(t.Context(), root)
	if err != nil || graph.Complete() {
		t.Fatalf("graph = %+v, err %v, want incomplete", graph, err)
	}
}

func TestCargoManifestReadsShareAggregateBudget(t *testing.T) {
	root := t.TempDir()
	manifest := "[package]\nname = \"app\"\n" + strings.Repeat("#", 64) + "\n"
	for _, name := range []string{"a", "b"} {
		writeFile(t, filepath.Join(root, name, "Cargo.toml"), manifest)
		writeFile(t, filepath.Join(root, name, "target", "generated.rs"), "use serde::Serialize;\n")
	}
	writeFile(t, filepath.Join(root, "0.rs"), "use a::b;\n")
	limits := defaultScanLimits()
	limits.maxSourceBytes = int64(len(manifest) + 18)
	walker := newSourceWalker(limits, []string{".rs"}, rustSkip)
	out, err := walker.walk(t.Context(), root, func(string, []byte, *scanAccumulator) {})
	if err != nil {
		t.Fatal(err)
	}
	if !out.reasons["aggregate source byte budget exceeded; traversal stopped"] {
		t.Fatalf("reasons = %v, want aggregate budget exhaustion", out.reasons)
	}
}

// An escape can stand for a letter of "path" or of "target", so a line with one counts unless it sets only text.
func TestCargoEscapedKeysAreIncomplete(t *testing.T) {
	for manifest, complete := range map[string]bool{
		"[lib]\n\"p\\u0061th\" = \"target/lib.rs\"\n":                         false,
		"lib = { \"p\\u0061th\" = \"target/lib.rs\" }\n":                      false,
		"lib = { \"p\\x61th\" = \"target/lib.rs\" }\n":                        false,
		"bin = [{ name = \"a\",\n\"p\\u0061th\" = \"target/lib.rs\" }]\n":     false,
		"[package]\nauthors = [\"Jos\\u00e9\", \"A\"] # \\u00e9\n":            true,
		"[package]\ndescription = \"caf\\u00e9: a = { b }\"\n# { \\u00e9 }\n": true,
	} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), manifest)
		writeFile(t, filepath.Join(root, "src", "main.rs"), "use serde::Serialize;\n")
		writeFile(t, filepath.Join(root, "target", "lib.rs"), "use openssl::ssl;\n")
		if g, err := NewRustScanner().ScanImports(t.Context(), root); err != nil || g.Complete() != complete {
			t.Errorf("%q: complete = %t, want %t (%v, %v)", manifest, g.Complete(), complete, g.CoverageReasons, err)
		}
	}
}

func TestCargoMemberPathIntoWorkspaceOutputIsIncomplete(t *testing.T) {
	for member, declared := range map[string]string{
		"app": "'../target/lib.rs'", "zlib": "'../target/lib.rs'", "dots": `"./../target/./lib.rs"`, "windows": `'..\target\lib.rs'`,
		"escaped": `"..\x2ftarget/lib.rs"`, "hidden": `"../\x74arget/lib.rs"`,
	} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), "[workspace]\nmembers = ['"+member+"']\n")
		writeFile(t, filepath.Join(root, member, "Cargo.toml"), "[lib]\npath = "+declared+"\n")
		writeFile(t, filepath.Join(root, member, "src", "main.rs"), "use serde::Serialize;\n")
		writeFile(t, filepath.Join(root, "target", "lib.rs"), "use openssl::ssl;\n")
		g, err := NewRustScanner().ScanImports(t.Context(), root)
		if err != nil || g.Complete() {
			t.Fatalf("member %s: graph = %+v, err = %v", member, g, err)
		}
	}
}

// A member, a build script or a module can lie in a directory that is left out. Its imports are not seen then.
func TestCargoReferencesIntoOutputMakeTheScanPartial(t *testing.T) {
	const pkg = "[package]\nname = \"app\"\n"
	for name, tc := range map[string]struct {
		file, body string
		partial    bool
	}{
		"nothing":               {"Cargo.toml", pkg, false},
		"member":                {"Cargo.toml", "[workspace]\nmembers = [\"vendor/foo\"]\n", true},
		"member on its line":    {"Cargo.toml", "[workspace]\nmembers = [\n  \"app\", # own [code]\n  \"vendor/foo\",\n]\n", true},
		"default member":        {"Cargo.toml", "[workspace]\ndefault-members = ['./vendor/foo']\n", true},
		"member pattern":        {"Cargo.toml", "[workspace]\nmembers = [\"*/foo\"]\n", true},
		"pattern in vendor":     {"Cargo.toml", "[workspace]\nmembers = [\"vendor/*\"]\n", true},
		"escaped member":        {"Cargo.toml", "[workspace]\nmembers = [\"\\x76endor/foo\"]\n", true},
		"build scripts":         {"Cargo.toml", pkg + "build = [\n  \"build.rs\",\n  \"target/gen.rs\",\n]\n", true},
		"ordinary members":      {"Cargo.toml", "[workspace]\nmembers = [\"crates/*\", \"app\", \"*\"]\nexclude = [\"vendor/foo\", \"target\"]\n", false},
		"excluded files":        {"Cargo.toml", pkg + "exclude = [\n  \"target\",\n  \"vendor\",\n]\n", false},
		"commented member":      {"Cargo.toml", "[workspace]\nmembers = [\n  \"app\",\n  # \"vendor/foo\",\n]\n", false},
		"module path":           {"src/lib.rs", "#[path = \"../vendor/foo/src/main.rs\"]\nmod foo;\n", true},
		"module path by escape": {"src/lib.rs", "#[path = \"../\\x76endor/foo/src/main.rs\"]\nmod foo;\n", true},
		"raw module path":       {"src/lib.rs", "#[path = r\"../vendor/foo/src/main.rs\"]\nmod foo;\n", true},
		"conditional path":      {"src/lib.rs", "#[cfg_attr(\n    unix,\n    path = \"../target/foo.rs\"\n)]\nmod foo;\n", true},
		"own module path":       {"src/lib.rs", "#[path = \"os/unix.rs\"]\nmod os;\n", false},
		"module beside":         {"lib.rs", "pub mod vendor;\n", true},
		"module with a body":    {"lib.rs", "mod vendor { pub mod foo; }\n", true},
		"module in src":         {"src/lib.rs", "mod vendor;\n", false},

		"output is a member":        {"Cargo.toml", "[workspace]\nmembers = [\"vendor\"]\n", true},
		"member with backslash":     {"Cargo.toml", "[workspace]\nmembers = ['vendor\\foo']\n", true},
		"quoted key":                {"Cargo.toml", "[workspace]\n\"members\" = [\"vendor/foo\"]\n", true},
		"member in several lines":   {"Cargo.toml", "[workspace]\nmembers = [\"\"\"\nvendor/foo\"\"\"]\n", true},
		"unreadable pattern":        {"Cargo.toml", "[workspace]\nmembers = [\"[/x\"]\n", true},
		"negated class":             {"Cargo.toml", "[workspace]\nmembers = [\"[!a]endor/foo\"]\n", true},
		"escaped quotes":            {"Cargo.toml", "[workspace]\nmembers = [\"a\\\"b\", \"vendor/foo\", \"c\\\"d\"]\n", true},
		"every directory":           {"Cargo.toml", "[workspace]\nmembers = [\"**\"]\n", true},
		"member outside":            {"Cargo.toml", "[workspace]\nmembers = [\"../app/vendor/foo\"]\n", true},
		"hash in a string":          {"Cargo.toml", pkg + "[dependencies]\nx = { version = \"a\\\"#\", path = \"vendor/foo\" }\n", true},
		"member of a member":        {"tools/Cargo.toml", "[workspace]\nmembers = [\"../vendor/foo\"]\n", true},
		"bracket in a comment":      {"Cargo.toml", pkg + "description = \"\"\"\nAn app # one\n\"\"\"\n[workspace]\nmembers = [\n  \"app\", # it's own [code]\n  \"vendor/foo\",\n]\n", true},
		"quote before the end":      {"Cargo.toml", pkg + "[dependencies]\nx = { a = \"\"\"b\"\"\"\", c = \"#\", path = \"vendor/foo\" }\n", true},
		"bracket in long member":    {"Cargo.toml", "[workspace]\nmembers = [\"\"\"crates/a\"]b\"\"\", \"vendor/foo\"]\n", true},
		"list in a string":          {"Cargo.toml", "[workspace]\nmembers = [\"members = [\", \"vendor/foo\"]\n", true},
		"parent of every directory": {"Cargo.toml", "[workspace]\nmembers = [\"a/**/../vendor/foo\"]\n", true},
		"class with a caret":        {"Cargo.toml", "[workspace]\nmembers = [\"[^v]endor/foo\"]\n", true},
		"too many members":          {"Cargo.toml", "[workspace]\nmembers = [" + manyMembers(8000) + "]\n", true},
		"many members":              {"Cargo.toml", "[workspace]\nmembers = [" + manyMembers(1000) + "]\n", false},
		"comments and long strings": {"Cargo.toml", pkg + "description = '''\nIt's # one\n'''\n# x = { path = \"vendor/foo\" }\n[workspace]\nmembers = [\n  \"app\", # it's ours\n]\n", false},
		"single quotes escape not":  {"Cargo.toml", "[workspace]\nmembers = ['a\\x']\n", false},
		"nested pattern":            {"Cargo.toml", "[workspace]\nmembers = [\"crates/*/*\", \"crates/*/derive\"]\n", false},
		"member above output":       {"Cargo.toml", "[workspace]\nmembers = [\"tools/target/x\", \".\"]\n", false},
		"packaged files":            {"Cargo.toml", pkg + "include = [\"src/**/*\", \"build.rs\", \"vendor/**\"]\nexclude = [\"build\", \"target\"] # path\n", false},
		"commented path":            {"Cargo.toml", pkg + "build = \"build.rs\" # writes into 'target'\n# x = { path = \"vendor/foo\" }\n", false},

		"example in a string":   {"lib.rs", `const S: &str = "mod vendor;";`, false},
		"example in raw string": {"lib.rs", `const S: &str = r#"#[path = "vendor/x.rs"] mod x;"#;`, false},
		"embedded raw quote":    {"src/lib.rs", `#[path = r#"../foo"/../vendor/foo/src/main.rs"#] mod foo;`, true},
		"own raw path":          {"src/lib.rs", `#[path = r##"os/unix.rs"##] mod os;`, false},
		"module of two paths":   {"src/lib.rs", "#[cfg_attr(a, cfg_attr(unix, path = \"../vendor/a.rs\"), cfg_attr(windows, path = \"win.rs\"))]\nmod foo;\n", true},
		"bracket in a string":   {"src/lib.rs", "#[cfg_attr(feature = \"a]\", path = \"../vendor/a.rs\")]\nmod foo;\n", true},
		"comments in a module":  {"src/lib.rs", "# [path = /* own */ \"../vendor/a.rs\"]\nmod foo;\n", true},
		"module inside a path":  {"src/lib.rs", "#[path = \"..\"]\nmod up { pub mod vendor; }\n", true},
		"target module":         {"lib.rs", "mod target;\n", true},
		"raw module name":       {"lib.rs", "mod r#vendor;\n", true},
		"comment behind module": {"lib.rs", "mod/* a */vendor /* b */;\n", true},
		"module of a file":      {"vendor.rs", "mod vendor;\n", true},
		"commented module":      {"lib.rs", "// mod vendor;\n/* #[path = \"vendor/a.rs\"] mod a; */\n", false},
		"longer name":           {"src/lib.rs", "#[path = \"../vendored/x.rs\"]\nmod foo;\n", false},
		"output that is absent": {"src/lib.rs", "#[path = \"../sub/target.rs\"]\nmod foo;\n", false},
		"module beside a path":  {"src/main.rs", "#[path = \"os/unix.rs\"]\nmod unix;\nmod target;\n", false},
		"path in a variable":    {"src/lib.rs", "fn f() { let path = \"../vendor/x\"; }\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"Cargo.toml": pkg, "src/main.rs": "use serde::Value;\nfn main() {}\n", "src/vendor/mod.rs": "use rand::random;\n",
				"vendor/foo/src/main.rs": "use openssl::ssl;\nfn main() {}\n", "target/gen.rs": "use openssl::ssl;\n",
			}
			files[tc.file] = tc.body
			for file, body := range files {
				writeFile(t, filepath.Join(root, filepath.FromSlash(file)), body)
			}
			graph, err := NewRustScanner().ScanImports(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if partial := len(graph.CoverageReasons) > 0; partial != tc.partial {
				t.Fatalf("partial = %t, want %t: %v", partial, tc.partial, graph.CoverageReasons)
			}
		})
	}
}

// A name in a manifest or a module leads to output beside that file, and to no other output of this name.
func TestCargoReferencesStartAtTheirFile(t *testing.T) {
	for name, tc := range map[string]struct {
		file, body string
		partial    bool
	}{
		"member of a nested workspace": {"tools/Cargo.toml", "[workspace]\nmembers = [\"vendor/foo\"]\n", false},
		"member of its crate":          {"nested/Cargo.toml", "[workspace]\nmembers = [\"vendor/foo\"]\n", true},
		"module below a file":          {"nested.rs", "mod vendor;\n", true},
		"module below another file":    {"other.rs", "mod vendor;\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "nested", "Cargo.toml"), "[package]\nname = \"nested\"\n")
			writeFile(t, filepath.Join(root, "nested", "src", "lib.rs"), "use serde::Value;\n")
			writeFile(t, filepath.Join(root, "nested", "vendor", "foo", "src", "lib.rs"), "use openssl::ssl;\n")
			writeFile(t, filepath.Join(root, filepath.FromSlash(tc.file)), tc.body)
			graph, err := NewRustScanner().ScanImports(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if partial := len(graph.CoverageReasons) > 0; partial != tc.partial {
				t.Fatalf("partial = %t, want %t: %v", partial, tc.partial, graph.CoverageReasons)
			}
		})
	}
}

func TestRustInlineModulePathCanEndInRS(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "src", "main.rs"), `use serde::Value; #[path = "../other.rs"] mod up { pub mod vendor; }`)
	writeFile(t, filepath.Join(root, "other.rs", "Cargo.toml"), "[package]\nname = 'other'\n")
	writeFile(t, filepath.Join(root, "other.rs", "vendor", "mod.rs"), "use openssl::ssl;\n")
	graph, err := NewRustScanner().ScanImports(t.Context(), root)
	if err != nil || graph.Complete() {
		t.Fatalf("unobserved inline module: %+v, %v", graph, err)
	}
}

// rustc compiles the file that a path attribute names, whatever its extension.
func TestAModuleFileWithoutTheRustExtensionMakesTheScanPartial(t *testing.T) {
	for name, tc := range map[string]struct {
		source  string
		partial bool
	}{
		"other extension":       {`#[path = "tls.rs.in"] mod tls;`, true},
		"no extension":          {`#[path = "tls"] pub(crate) mod tls;`, true},
		"raw string":            {`#[path = r#"tls.inc"#] mod tls;`, true},
		"raw identifiers":       {`#[r#path = "tls.inc"] mod r#tls;`, true},
		"escaped name":          {`#[path = "tls\u{2e}inc"] mod tls;`, true},
		"over lines":            {"#[path =\n  \"tls.inc\"]\n#[allow(unused)]\nmod tls;", true},
		"cfg_attr":              {`#[cfg_attr(windows, path = "tls.inc")] mod tls;`, true},
		"cfg_attr with strings": {`#[cfg_attr(feature = "a]", path = "tls.inc")] mod tls;`, true},
		"nested cfg_attr":       {`#[cfg_attr(unix, cfg_attr(test, path = "tls.inc"))] mod tls;`, true},
		"file in a directory":   {`#[path = "other"] mod a { mod b; } #[path = "tls.inc"] mod tls;`, true},
		"open attribute":        {`#[path = "tls.inc"] #[doc = "a] mod x {"] mod tls;`, true},
		"nested brackets":       {`#[path = "tls.inc"] #[rustfmt::skip([] mod x {})] mod tls;`, true},
		"before another module": {`#[path = "tls.inc"] mod tls; #[path = "tls.rs"] mod ok;`, true},
		"raw cfg_attr":          {`#[r#cfg_attr(unix, path = "tls.inc")] mod tls;`, true},
		"attribute in cfg_attr": {`#[cfg_attr(unix, rustfmt::skip(#[x]), path = "tls.inc")] mod tls;`, true},
		"name with a hash":      {`#[path = "tls.rs#"] mod tls;`, true},
		"name with a quote":     {`#[path = r#"tls.rs""#] mod tls;`, true},
		"rare white space":      {"#[path\v=\u2028\"tls.inc\"] mod tls;", true},
		"inner attribute":       {`mod a { # ! [path = "tls.inc"] mod tls; }`, true},
		"escaped traversal":     {`#[path = "\x2e\x2e/../shared/a.rs"] mod tls;`, true},
		"inline parent root":    {`#[path = "../.."] mod a { mod child; }`, true},
		"inline outside scan":   {`#[path = "../../external"] mod a { mod child; }`, true},
		"above the scan":        {`#[path = "../../shared/tls.rs"] mod tls;`, true},
		"absolute path":         {`#[path = "/shared/tls.rs"] mod tls;`, true},
		"drive":                 {`#[path = r"C:\shared\tls.rs"] mod tls;`, true},

		"usual extension":        {`#[path = "tls.rs"] mod tls;`, false},
		"raw usual extension":    {`#[path = r"tls.rs"] mod tls;`, false},
		"upper case":             {`#[path = "TLS.RS"] mod tls;`, false},
		"directory":              {`#[path = "other"] mod a { pub mod b; }`, false},
		"directory, attributes":  {"#[path = \"other\"]\n#[allow(dead_code)]\npub(in crate::x) mod a { pub mod b; }", false},
		"directory, conditional": {`#[cfg_attr(windows, path = "other")] mod a { pub mod b; }`, false},
		"template":               {`#[template(path = "a.html")] struct A;`, false},
		"template with a flag":   {`#[template(escape = "none", path = "a.html")] struct A;`, false},
		"route after cfg_attr":   {`#[cfg_attr(test, allow(unused))] #[route(get, path = "/a")] fn a() {}`, false},
		"route in cfg_attr":      {`#[cfg_attr(feature = "a", utoipa::path(get, path = "/a"))] fn a() {}`, false},
		"template in cfg_attr":   {`#[cfg_attr(feature = "ssr", template(path = "a.html"))] struct A;`, false},
		"after a feature":        {`#[cfg_attr(feature = "x", allow(unused))] #[route(get, path = "/a")] fn a() {}`, false},
		"macro after cfg_attr":   {`#[cfg_attr(test, allow(unused))] fn a() { println!("{path}", path = "x"); }`, false},
		"beside the source":      {`#[path = "../shared/tls.rs"] mod tls;`, false},
		"variable":               {`fn a() { let path = "a.html"; }`, false},
		"comment":                {`// #[path = "tls.inc"] mod tls;`, false},
		"string":                 {`const A: &str = r#"#[path = "tls.inc"] mod tls;"#;`, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, filepath.FromSlash("Cargo.toml")), "[dependencies]\nopenssl = \"0.10\"\n")
			writeFile(t, filepath.Join(root, filepath.FromSlash("src/main.rs")), tc.source+"\nuse serde::Serialize;\n")
			writeFile(t, filepath.Join(root, filepath.FromSlash("src/other/b.rs")), "")
			writeFile(t, filepath.Join(root, filepath.FromSlash("src/tls.inc")), "use openssl::ssl;\n")
			graph, err := NewRustScanner().ScanImports(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(graph.CoverageReasons) > 0; got != tc.partial {
				t.Fatalf("reasons = %q, want partial = %t", graph.CoverageReasons, tc.partial)
			}
		})
	}
}

func TestRustPathsAreReadInLinearTime(t *testing.T) {
	for _, unit := range []string{"[", "#[", "# [ ", "#[cfg_attr(", `#[path = "a"] `, `, path = "a"`, "] ", "\v"} {
		m := rustOutputModules{dirs: map[string]bool{}, names: map[string]bool{}}
		start := time.Now()
		m.observe("a.rs", strings.Repeat(unit, (2<<20)/len(unit)))
		if took := time.Since(start); took > 10*time.Second {
			t.Fatalf("%q took %v", unit, took)
		}
	}
}

// A pattern that matches build output takes it for a member only when it is a crate.
func TestACargoPatternTakesOutputThatIsACrate(t *testing.T) {
	for _, crate := range []bool{true, false} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), "[workspace]\nmembers = [\"*\"]\n")
		writeFile(t, filepath.Join(root, "app", "src", "main.rs"), "use serde::Value;\n")
		writeFile(t, filepath.Join(root, "vendor", "src", "lib.rs"), "use openssl::ssl;\n")
		if crate {
			writeFile(t, filepath.Join(root, "vendor", "Cargo.toml"), "[package]\nname = \"vendor\"\n")
		}
		graph, err := NewRustScanner().ScanImports(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		if partial := len(graph.CoverageReasons) > 0; partial != crate {
			t.Fatalf("crate = %t: partial = %t: %v", crate, partial, graph.CoverageReasons)
		}
	}
}

func TestCargoGlobCannotRuleOutUnreadableManifest(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Cargo.toml"), "[workspace]\nmembers = ['*']\n")
	writeFile(t, filepath.Join(root, "src", "main.rs"), "use serde::Value;\n")
	writeFile(t, filepath.Join(root, "vendor", "Cargo.toml"), "[package]\nname = 'vendor'\n")
	dir := filepath.Join(root, "vendor")
	if err := os.Chmod(dir, 0); err != nil {
		t.Skip(err)
	}
	defer os.Chmod(dir, 0700)
	if _, err := os.Stat(filepath.Join(dir, "Cargo.toml")); !os.IsPermission(err) {
		t.Skip("directory lookup is permitted")
	}
	g, err := NewRustScanner().ScanImports(t.Context(), root)
	if err != nil || g.Complete() {
		t.Fatalf("unreadable member: %+v, %v", g, err)
	}
}

// Input that repeats the start of a construct must not take quadratic time.
func TestCargoReferencesTakeLinearTime(t *testing.T) {
	const size = 1 << 20
	for name, tc := range map[string]struct{ file, body string }{
		"open attributes":  {"src/lib.rs", strings.Repeat("#[mod vendor;", size/13)},
		"open paths":       {"src/lib.rs", strings.Repeat("[path=#", size/7)},
		"spaces":           {"src/lib.rs", strings.Repeat("(        path  ", size/15)},
		"open lists":       {"Cargo.toml", strings.Repeat("members=[", size/9)},
		"open strings":     {"Cargo.toml", strings.Repeat("members=['a\"]", size/14)},
		"members":          {"Cargo.toml", "members = [" + strings.Repeat("\"a*/*\",", size/7) + "]"},
		"escaped lists":    {"Cargo.toml", strings.Repeat("members=[\\\"members=[]", size/22)},
		"open long string": {"Cargo.toml", strings.Repeat("\n\\\"\"\"", size/5)},
		"comment on lines": {"Cargo.toml", strings.Repeat("\"\" # a\n", size/7)},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "Cargo.toml"), "[workspace]\n")
			writeFile(t, filepath.Join(root, "src", "main.rs"), "use serde::Value;\n")
			writeFile(t, filepath.Join(root, "vendor", "lib.rs"), "use openssl::ssl;\n")
			writeFile(t, filepath.Join(root, filepath.FromSlash(tc.file)), tc.body)
			start := time.Now()
			if _, err := NewRustScanner().ScanImports(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 30*time.Second {
				t.Fatalf("%d bytes took %s", len(tc.body), took)
			}
		})
	}
}

func TestCargoComparisonBudget(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Cargo.toml"), "[workspace]\nmembers = ['aaa','bbb','ccc','ddd','eee','fff']\n")
	writeFile(t, filepath.Join(root, "lib.rs"), "use serde::Value;\n")
	for _, dir := range []string{"vendor", "target"} {
		writeFile(t, filepath.Join(root, dir, "lib.rs"), "use openssl::ssl;\n")
	}
	for _, limits := range []scanLimits{
		{maxEntries: 10, maxSourceBytes: 1000},
		{maxEntries: 100, maxSourceBytes: 100},
	} {
		scanner := NewRustScanner()
		scanner.limits.maxEntries = limits.maxEntries
		scanner.limits.maxSourceBytes = limits.maxSourceBytes
		graph, err := scanner.ScanImports(t.Context(), root)
		if err != nil || graph.Complete() {
			t.Errorf("limits %+v: expected incomplete coverage, got %+v, %v", limits, graph, err)
		}
	}
}

func manyMembers(count int) string {
	var list strings.Builder
	for i := range count {
		fmt.Fprintf(&list, "\"crates/member-%d\", ", i)
	}
	return list.String()
}

// Each excluded directory is compared with every target, so their total length is bounded.
func TestCargoTargetsAreBounded(t *testing.T) {
	out := newScanAccumulator()
	out.addCargoTargets(".", []string{"app", "app", strings.Repeat("a/", maxCargoTargetBytes)})
	out.addCargoTargets(".", []string{"later"})
	if len(out.cargoTargets) != 2 || !out.cargoTargets["app"] || !out.cargoTargets[anyCargoTarget] {
		t.Fatalf("%d targets are kept", len(out.cargoTargets))
	}
}
