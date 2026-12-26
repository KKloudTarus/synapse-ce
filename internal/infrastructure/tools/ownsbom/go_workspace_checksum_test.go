package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestWorkspaceReplacementChecksum(t *testing.T) {
	const (
		require = "module app\nrequire example.org/dep v1.0.0\n"
		own     = "example.org/dep v1.0.0 " + goSumA
		target  = "example.org/fork v1.0.1"
		fork    = "example.org/dep => " + target
		local   = "example.org/dep => \"./local copy\""
		source  = "example.org/fork@v1.0.1"
	)
	for _, tc := range []struct {
		name, replace, sums, h1, module string
	}{
		{"versioned", fork, target + " " + goSumB, goSumB, source},
		{"local", local, "", "", ""},
		{"other version", "example.org/dep v1.0.1 => ./local", "", goSumA, ""},
		{"exact beats wildcard", local + "\nexample.org/dep v1.0.0 => " + target, target + " " + goSumB, goSumB, source},
		{"conflicting replacements", local + "\n" + fork, target + " " + goSumB, "", ""},
		{"manifest only", fork, target + "/go.mod " + goSumB, "", ""},
		{"missing", fork, "", "", ""},
		{"no value", fork, target, "", ""},
		{"malformed", fork, target + " h1:bad", "", ""},
		{"conflicting sums", fork, target + " " + goSumA + "\n" + target + " " + goSumB, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := strings.Split(own+"\n"+tc.sums, "\n")
			for _, dir := range []string{"a", "z"} {
				_, c := mergedComponent(t, "example.org/dep", map[string]string{
					"go.work":       "go 1.22\nuse ./" + dir + "\nreplace (\n" + tc.replace + "\n)\n",
					dir + "/go.mod": require,
					dir + "/go.sum": strings.Join(lines, "\n"),
				})
				if c.PURL != "pkg:golang/example.org/dep@v1.0.0" || c.GoModule == nil || c.GoModule.Requirement != "v1.0.0" ||
					c.GoModule.ContentH1 != tc.h1 || c.GoModule.ContentModule != tc.module {
					t.Errorf("%s content = %+v, want (%q, %q)", c.PURL, c.GoModule, tc.h1, tc.module)
				}
				slices.Reverse(lines)
			}
		})
	}
}

func TestWorkspaceChecksumScope(t *testing.T) {
	const (
		mod  = "module app\nrequire example.org/dep v1.0.0\n"
		sum  = "example.org/dep v1.0.0 " + goSumA + "\n"
		work = "go 1.22\nuse ./app\nreplace example.org/dep => ./local\n"
	)
	for _, tc := range []struct {
		name, root, nested, replace, want string
	}{
		{"workspace overrides exact go.mod", work, "", "replace example.org/dep v1.0.0 => example.org/dep v1.0.0\n", ""},
		{"nonmember", strings.Replace(work, "./app", "./other", 1), "", "", goSumA},
		{"nearest workspace", work, "go 1.22\nuse .\n", "", goSumA},
		{"empty workspace", "", "", "", goSumA},
		{"adjacent replacement", "", "replace example.org/dep => ./local\n", "", ""},
		{"unresolved target", "", "use .\nreplace example.org/dep =>\n", "", ""},
		{"malformed parent workspace", "go 1.22\nuse ./app\nreplace example.org/dep =>\n", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"go.work": tc.root, "app/go.mod": mod + tc.replace, "app/go.sum": sum}
			if tc.nested != "" {
				files["app/go.work"] = tc.nested
			}
			root, c := mergedComponent(t, "example.org/dep", files)
			if c.GoModule == nil || c.GoModule.ContentH1 != tc.want {
				t.Fatalf("content = %+v, want %q", c.GoModule, tc.want)
			}
			if tc.nested != "" {
				return
			}
			// Scanning just the member must never read its parent workspace.
			dir := filepath.Join(root, "app")
			comps, _, err := (GoMod{}).Parse(t.Context(), ParseInput{Dir: dir, Root: dir, Content: []byte(mod)})
			if err != nil || len(comps) != 1 || comps[0].GoModule.ContentH1 != goSumA {
				t.Fatalf("standalone module = %+v, err %v", comps, err)
			}
		})
	}
}

func TestWorkspaceChecksumCacheIdentity(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"go.mod": goModA, "go.work": "use .\nreplace golang.org/x/crypto => ./a\n"})
	before := identityOf(t, reg, dir)
	writeStamped(t, dir, map[string]string{"go.work": "use .\nreplace golang.org/x/crypto => ./b\n"})
	if before == identityOf(t, reg, dir) {
		t.Fatal("changing go.work reused the cached inventory")
	}
}

func TestUnreadableWorkspaceChecksum(t *testing.T) {
	const mod = "module app\nrequire example.org/dep v1.0.0\n"
	for _, kind := range []string{"directory", "symlink", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			writeStamped(t, root, map[string]string{"app/go.mod": mod, "app/go.sum": "example.org/dep v1.0.0 " + goSumA + "\n"})
			work := filepath.Join(root, "go.work")
			switch kind {
			case "directory":
				if err := os.Mkdir(work, 0o700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("missing", work); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			case "oversized":
				f, err := os.Create(work)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Truncate(maxManifestBytes + 1); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			in := ParseInput{Dir: filepath.Join(root, "app"), Root: root, Content: []byte(mod), inputs: &inputRecorder{}}
			comps, _, err := (GoMod{}).Parse(t.Context(), in)
			if err != nil || len(comps) != 1 || comps[0].GoModule.ContentH1 != "" {
				t.Fatalf("components = %+v, err = %v", comps, err)
			}
			if !in.inputs.unkeyed {
				t.Fatal("ambiguous workspace must not be cached")
			}
			if kind != "oversized" {
				reg, err := DefaultRegistry()
				if err != nil {
					t.Fatal(err)
				}
				if _, cacheable, err := reg.SBOMProducerIdentity(context.Background(), root); err != nil || cacheable {
					t.Fatalf("nonregular workspace cacheable = %v, err = %v", cacheable, err)
				}
			}
		})
	}
}

func TestWorkspaceAbsoluteMember(t *testing.T) {
	root := t.TempDir()
	mod := "module app\nrequire example.org/dep v1.0.0\n"
	app := filepath.Join(root, "app")
	work := "go 1.22\nuse " + strconv.Quote(filepath.ToSlash(app)) + "\nreplace example.org/dep => ./local\n"
	writeStamped(t, root, map[string]string{"go.work": work, "app/go.mod": mod, "app/go.sum": "example.org/dep v1.0.0 " + goSumA + "\n", "other/go.mod": mod, "other/go.sum": "example.org/dep v1.0.0 " + goSumA + "\n"})
	for _, tc := range []struct{ dir, want string }{{"app", ""}, {"other", goSumA}} {
		inputs := &inputRecorder{}
		comps, _, err := (GoMod{}).Parse(t.Context(), ParseInput{Dir: filepath.Join(root, tc.dir), Root: root, Content: []byte(mod), inputs: inputs})
		if err != nil || len(comps) != 1 || comps[0].GoModule.ContentH1 != tc.want {
			t.Fatalf("%s: %+v %v", tc.dir, comps, err)
		}
		if !inputs.unkeyed {
			t.Fatal("absolute membership must disable caching")
		}
	}
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if _, cacheable, err := reg.SBOMProducerIdentity(context.Background(), root); err != nil || cacheable {
		t.Fatalf("cacheable %v err %v", cacheable, err)
	}
}
