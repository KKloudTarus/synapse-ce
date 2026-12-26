package dotnetreach

import (
	"encoding/json"
	"fmt"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveAssembliesFromAssets(t *testing.T) {
	cache := t.TempDir()
	// Lay out a fake package cache: <cache>/serilog/3.1.1/lib/net8.0/Serilog.dll present; the awssdk.s3
	// runtime dll present too (its namespace is Amazon.S3, unrelated to the id, which is the whole point).
	mustWrite(t, filepath.Join(cache, "serilog", "3.1.1", "lib", "net8.0", "Serilog.dll"), "MZ")
	mustWrite(t, filepath.Join(cache, "awssdk.s3", "3.7.0", "lib", "netstandard2.0", "AWSSDK.S3.dll"), "MZ")

	assets := `{
	  "version": 3,
	  "targets": {
	    "net8.0": {
	      "Serilog/3.1.1": {"type":"package","compile":{"lib/net8.0/Serilog.dll":{}},"runtime":{"lib/net8.0/Serilog.dll":{}}},
	      "AWSSDK.S3/3.7.0": {"type":"package","compile":{"lib/netstandard2.0/AWSSDK.S3.dll":{}}},
	      "Missing.Pkg/1.0.0": {"type":"package","compile":{"lib/net8.0/Missing.Pkg.dll":{}}},
	      "Meta.Only/2.0.0": {"type":"package","compile":{"lib/net8.0/_._":{}}},
	      "Some.Project/1.0.0": {"type":"project"}
	    }
	  },
	  "libraries": {
	    "Serilog/3.1.1": {"type":"package","path":"serilog/3.1.1","files":["lib/net8.0/Serilog.dll"]},
	    "AWSSDK.S3/3.7.0": {"type":"package","path":"awssdk.s3/3.7.0","files":["lib/netstandard2.0/AWSSDK.S3.dll"]},
	    "Missing.Pkg/1.0.0": {"type":"package","path":"missing.pkg/1.0.0","files":["lib/net8.0/Missing.Pkg.dll"]},
	    "Meta.Only/2.0.0": {"type":"package","path":"meta.only/2.0.0","files":[]}
	  },
	  "packageFolders": {"` + filepath.ToSlash(cache) + `": {}}
	}`

	got, reasons, err := ResolveAssembliesFromAssets([]byte(assets))
	if err != nil {
		t.Fatal(err)
	}
	// Serilog fully resolved.
	if pa, ok := got["serilog"]; !ok || !pa.Complete || len(pa.Paths) != 1 {
		t.Fatalf("serilog: want complete with 1 path, got %+v", pa)
	}
	// AWSSDK.S3 fully resolved (real dll present).
	if pa, ok := got["awssdk.s3"]; !ok || !pa.Complete || len(pa.Paths) != 1 {
		t.Fatalf("awssdk.s3: want complete with 1 path, got %+v", pa)
	}
	// Missing.Pkg: library present but dll missing on disk -> incomplete (fail-closed).
	if pa, ok := got["missing.pkg"]; !ok || pa.Complete {
		t.Fatalf("missing.pkg: want present-but-incomplete, got %+v", pa)
	}
	// Meta.Only: only a _._ placeholder -> complete with zero paths (ships no assembly).
	if pa, ok := got["meta.only"]; !ok || !pa.Complete || len(pa.Paths) != 0 {
		t.Fatalf("meta.only: want complete with 0 paths, got %+v", pa)
	}
	// project reference is not a NuGet package.
	if _, ok := got["some.project"]; ok {
		t.Error("project reference must not be resolved as a package")
	}
	if len(reasons) == 0 {
		t.Error("a missing assembly must produce a coverage reason")
	}
}

func TestResolveAssembliesRejectsCacheEscape(t *testing.T) {
	cache := t.TempDir()
	// A file OUTSIDE the cache that a hostile library path tries to reach via "..".
	outside := filepath.Join(t.TempDir(), "evil.dll")
	mustWrite(t, outside, "MZ")
	assets := `{"version":3,
	  "targets":{"net8.0":{"Evil/1.0.0":{"type":"package","compile":{"evil.dll":{}}}}},
	  "libraries":{"Evil/1.0.0":{"type":"package","path":"../../` + filepath.Base(filepath.Dir(outside)) + `/../` + filepath.Base(filepath.Dir(outside)) + `","files":["evil.dll"]}},
	  "packageFolders":{"` + filepath.ToSlash(cache) + `":{}}}`
	got, _, err := ResolveAssembliesFromAssets([]byte(assets))
	if err != nil {
		t.Fatal(err)
	}
	if pa := got["evil"]; pa.Complete || len(pa.Paths) != 0 {
		t.Errorf("a library path escaping the cache root must not resolve; got %+v", pa)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveAssembliesUnionsMultipleVersions(t *testing.T) {
	cache := t.TempDir()
	mustWrite(t, filepath.Join(cache, "foo", "1.0.0", "lib", "net472", "Foo.dll"), "MZ")
	mustWrite(t, filepath.Join(cache, "foo", "2.0.0", "lib", "net8.0", "Foo.dll"), "MZ")
	assets := `{"version":3,
	  "targets":{
	    "net472":{"Foo/1.0.0":{"type":"package","compile":{"lib/net472/Foo.dll":{}}}},
	    "net8.0":{"Foo/2.0.0":{"type":"package","compile":{"lib/net8.0/Foo.dll":{}}}}
	  },
	  "libraries":{
	    "Foo/1.0.0":{"type":"package","path":"foo/1.0.0","files":["lib/net472/Foo.dll"]},
	    "Foo/2.0.0":{"type":"package","path":"foo/2.0.0","files":["lib/net8.0/Foo.dll"]}
	  },
	  "packageFolders":{"` + filepath.ToSlash(cache) + `":{}}}`
	got, _, err := ResolveAssembliesFromAssets([]byte(assets))
	if err != nil {
		t.Fatal(err)
	}
	pa := got["foo"]
	if len(pa.Paths) != 2 {
		t.Errorf("two versions of the same id must union their assemblies (both TFMs); got %v", pa.Paths)
	}
}

func TestResolveAssembliesIncludesRuntimeTargets(t *testing.T) {
	cache := t.TempDir()
	mustWrite(t, filepath.Join(cache, "foo", "1.0.0", "runtimes", "win", "lib", "net8.0", "Foo.dll"), "MZ")
	assets := `{"version":3,
	  "targets":{"net8.0":{"Foo/1.0.0":{"type":"package","runtimeTargets":{"runtimes/win/lib/net8.0/Foo.dll":{"assetType":"runtime","rid":"win"}}}}},
	  "libraries":{"Foo/1.0.0":{"type":"package","path":"foo/1.0.0","files":["runtimes/win/lib/net8.0/Foo.dll"]}},
	  "packageFolders":{"` + filepath.ToSlash(cache) + `":{}}}`
	got, _, err := ResolveAssembliesFromAssets([]byte(assets))
	if err != nil {
		t.Fatal(err)
	}
	if pa := got["foo"]; len(pa.Paths) != 1 || !pa.Complete {
		t.Errorf("a RID-specific runtimeTargets assembly must be resolved; got %+v", pa)
	}
}

func TestNormalVersion(t *testing.T) {
	for version, want := range map[string]string{
		"1": "1.0.0", "1.0": "1.0.0", "1.0.0.0": "1.0.0", "1.2.3.4": "1.2.3.4", "01.002": "1.2.0", "1.0-Beta.1": "1.0.0-beta.1", "1.0.0+abc": "1.0.0", "2.0.0-rc-1+x": "2.0.0-rc-1",
	} {
		if got := normalVersion(version); got != want {
			t.Errorf("%s: %s, want %s", version, got, want)
		}
	}
}

func TestNormalRange(t *testing.T) {
	same := [][]string{
		{"1.0", "[1.0.0, )", " [1.0.0,) "}, {"[1.0]", "[1.0.0, 1.0.0]", "[1.0.0]"}, {"(1.0, 2.0]", "(1.0.0,2.0.0]"}, {"(,2.0)", "(, 2.0.0)", "[,2.0)"},
		{"1.*", "[1.*, )"}, {"1.0*"}, {"2.0-RC.1+build", "[2.0.0-rc.1, )"}, {"", "[]", "[1.0,2.0,3.0]", "1.0-" + strings.Repeat("a", 300)},
	}
	seen := map[string]string{}
	for _, texts := range same {
		want := normalRange(texts[0])
		if other, twice := seen[want]; twice {
			t.Errorf("%q and %q are both %q", texts[0], other, want)
		}
		seen[want] = texts[0]
		for _, text := range texts {
			if got := normalRange(text); got != want {
				t.Errorf("%q: %q, want %q", text, got, want)
			}
		}
	}
	if from, exclusive := normalRange("[1.0, )"), normalRange("(1.0, )"); from == exclusive {
		t.Errorf("a range with and without its lowest version are both %q", from)
	}
}

// A graph can have many frameworks that the project does not name.
func TestRestoredIsBounded(t *testing.T) {
	var assets assetsFile
	var frameworks strings.Builder
	asked := map[string]srcimports.AskedPackages{}
	for i := range 200_000 {
		fmt.Fprintf(&frameworks, `"%d":{},`, i)
	}
	for i := range 60 {
		framework := fmt.Sprintf("net%d.0", i)
		packages := map[string]srcimports.AskedVersion{}
		for id := range 5_000 {
			packages[fmt.Sprint("p", id)] = srcimports.AskedVersion{Version: "1.0"}
		}
		asked[framework] = srcimports.AskedPackages{Packages: packages}
	}
	if err := json.Unmarshal([]byte(`{"project":{"frameworks":{`+strings.TrimSuffix(frameworks.String(), ",")+`}}}`), &assets); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if assets.restored(asked, nil, newProjectViews(nil)) || assets.restored(map[string]srcimports.AskedPackages{"": asked["net1.0"]}, nil, newProjectViews(nil)) {
		t.Error("the graph has none of the frameworks")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// The scan gives no negative verdict when the graphs have more to compare than the limit.
func TestProjectViewsAreBounded(t *testing.T) {
	graph := func(frameworks, packages int) assetsFile {
		var asked, targets []string
		for i := range frameworks {
			var ranges []string
			for j := range packages {
				ranges = append(ranges, fmt.Sprintf(`"p%d":{"version":"%d"}`, j, i))
			}
			asked = append(asked, fmt.Sprintf(`"net8.0-windows10.0.%d":{"dependencies":{%s}}`, i, strings.Join(ranges, ",")))
			targets = append(targets, fmt.Sprintf(`"net8.0-windows10.0.%d":{"core/1.0.0":{"type":"project","dependencies":{%s}}}`, i, strings.ReplaceAll(strings.ReplaceAll(strings.Join(ranges, ","), `{"version":`, ""), "}", "")))
		}
		assets, err := parseAssets([]byte(`{"targets":{` + strings.Join(targets, ",") + `},"libraries":{"core/1.0.0":{"type":"project","path":"../core/core.csproj"}},"project":{"frameworks":{` + strings.Join(asked, ",") + `}}}`))
		if err != nil {
			t.Fatal(err)
		}
		return assets
	}
	const core = "core/core.csproj"
	assets := graph(20, 500)
	views := newProjectViews([]srcimports.DotNetProject{{Path: core}})
	views.add(assets, core, nil, nil)
	if !views.agree() {
		t.Error("one graph is within the limit")
	}
	views.kept = maxViewKept - 100
	views.add(assets, core, nil, nil)
	if views.agree() {
		t.Error("more is kept than the limit")
	}
	if kept := len(views.exports[1]); kept > 21 {
		t.Errorf("%d frameworks kept", kept)
	}
	// The number of views and exports grows together. Keep ordinary restores,
	// but stop comparing when their product exceeds the linear work budget.
	for _, n := range []int{20, 40, 80, 90, 200, 400, 800} {
		views = newProjectViews([]srcimports.DotNetProject{{Path: core}})
		views.add(graph(n, 0), core, nil, nil)
		if views.kept < 24*n {
			t.Errorf("%d kept for %d exports and views", views.kept, n)
		}
		before := views.work
		current := views.agree()
		if n <= 90 && !current {
			t.Errorf("rejected a current restore with %d frameworks", n)
		}
		if n >= 200 && current {
			t.Errorf("accepted %d frameworks beyond the comparison budget", n)
		}
		if work := views.work - before; work > 128*n {
			t.Errorf("%d steps for %d frameworks exceeds the linear budget", work, n)
		}
	}
	views = newProjectViews([]srcimports.DotNetProject{{Path: core}})
	views.work = maxViewWork - 100
	views.add(assets, core, nil, nil)
	if views.agree() {
		t.Error("more work is done than the limit")
	}
}

// The path of a project can be long, and each entry in the graph can lead there.
func TestLongPathsInGraphsAreBounded(t *testing.T) {
	deep := strings.Repeat("d/", 1_900) + "app.csproj"
	var libraries, references strings.Builder
	for i := range 5_000 {
		fmt.Fprintf(&libraries, `"%d/1":{"type":"project","path":"%d"},`, i, i)
		fmt.Fprintf(&references, `"/%d":{},`, i)
	}
	assets, err := parseAssets([]byte(`{"libraries":{` + strings.TrimSuffix(libraries.String(), ",") + `},"project":{"restore":{"projectPath":"/` + deep + `","frameworks":{"net8.0":{"projectReferences":{` + strings.TrimSuffix(references.String(), ",") + `}}}},"frameworks":{"net8.0":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	views := newProjectViews([]srcimports.DotNetProject{{Path: deep}})
	views.add(assets, deep, views.projectReferences(assets, deep), nil)
	if work := 2 * 5_000 * len(deep) / 16; views.work < work {
		t.Errorf("%d steps, want at least %d", views.work, work)
	}
	if kept := 5_000 * len(deep) / 8; views.kept < kept {
		t.Errorf("%d kept, want at least %d", views.kept, kept)
	}
	if !views.agree() {
		t.Error("the paths are within the limit")
	}
	other := newProjectViews(nil)
	other.kept = maxViewKept - 100
	other.projectReferences(assets, deep)
	if known := len(other.paths); known > 2 || other.agree() {
		t.Errorf("%d paths kept", known)
	}
}

func TestTwoFrameworksWithOneNameAreNotCertain(t *testing.T) {
	assets, err := parseAssets([]byte(`{"project":{"restore":{"projectPath":"/a/a.csproj","frameworks":{"net8.0":{"targetAlias":"x"},"net9.0":{"targetAlias":"X"}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	views := newProjectViews(nil)
	if views.projectReferences(assets, "a/a.csproj"); views.agree() {
		t.Error("the references of one framework stand for both")
	}
}

// The choices are those of NuGet in the .NET SDK 8.0.428.
func TestNearnessFollowsNuGet(t *testing.T) {
	for _, tc := range []struct {
		consumer, want string
		others         []string
	}{
		{"net8.0-windows7.0", "net8.0", []string{"net6.0-windows7.0", "net9.0", "net8.0-android34.0"}},
		{"net8.0-windows7.0", "net8.0-windows7.0", []string{"net8.0"}},
		{"net8.0-windows7.0", "net6.0-windows7.0", []string{"net6.0", "netstandard2.0"}},
		{"net8.0-windows10.0.19041", "net6.0-windows10.0.17763", []string{"net6.0-windows7.0", "net6.0-windows10.0.22000"}},
		{"net8.0", "net6.0", []string{"net6.0-windows7.0", "netstandard2.1", "net48"}},
		{"net8.0", "net472", []string{"net48"}},
		{"net8.0/win-x64", "net461", []string{"net45", "net472"}},
		{"net8.0", "net46", []string{"net45", "net472"}},
		{"net8.0", "netstandard2.0", []string{"net472"}},
		{".NETCoreApp,Version=v2.1", "netstandard2.0", []string{"netstandard2.1"}},
		{".NETCoreApp,Version=v3.1", "netstandard2.1", []string{"netstandard2.0", "net5.0"}},
		{".NETFramework,Version=v4.5.2", "netstandard1.2", []string{"netstandard1.3", "netstandard2.0"}},
		{".NETFramework,Version=v4.6", "netstandard1.3", []string{"netstandard2.0", "net461"}},
		{".NETFramework,Version=v4.6.1", "netstandard2.0", []string{"netstandard1.3"}},
		{".NETFramework,Version=v4.8", "net45", []string{"netstandard2.0"}},
		{".NETStandard,Version=v2.0", "netstandard1.3", []string{"netstandard2.1", "net45", "net8.0"}},
	} {
		consumer := parseFramework(tc.consumer)
		want := parseFramework(tc.want).nearness(consumer)
		if want == (nearness{}) {
			t.Errorf("%s does not fit %s", tc.want, tc.consumer)
		}
		for _, other := range tc.others {
			if n := parseFramework(other).nearness(consumer); n == want || want.max(n) != want {
				t.Errorf("for %s, %s is as near as %s", tc.consumer, other, tc.want)
			}
		}
	}
}

func TestUnresolvedProjectPathsStopViewComparison(t *testing.T) {
	assets, err := parseAssets([]byte(`{"project":{"frameworks":{"net8.0":{},"net9.0":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	views := newProjectViews([]srcimports.DotNetProject{{Path: "app.csproj"}})
	asked := map[string]srcimports.AskedPackages{"": {Projects: make([]srcimports.AskedProject, 1000)}}
	views.add(assets, "app.csproj", nil, asked)
	if views.agree() {
		t.Fatal("unresolved paths replayed across frameworks without consuming the work budget")
	}
}
