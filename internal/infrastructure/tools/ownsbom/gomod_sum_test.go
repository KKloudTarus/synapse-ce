package ownsbom

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	goSumA = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	goSumB = "h1:LCa0ykoHnAnN0YO0amhOKjgsoKD3k+8Mw3Ct4hT5Ioc="
)

func TestGoModRecordsContentChecksumsFromGoSum(t *testing.T) {
	manifest := `module app

require (
	example.org/pinned v1.0.0
	example.org/manifestonly v1.0.0 // indirect
	example.org/local v1.0.0
	example.org/forked v1.0.0
	example.org/nosuffix v1.0.0
	example.org/missing v1.0.0
)

replace example.org/local => ../local
replace example.org/forked v1.0.0 => example.org/fork v1.0.1
replace example.org/nosuffix v1.0.0 => example.org/absent v1.0.2
`
	sums := "example.org/pinned v1.0.0 " + goSumA + "\n" +
		"example.org/pinned v1.0.0/go.mod " + goSumB + "\n" +
		"example.org/pinned v0.9.0 " + goSumB + "\n" +
		"example.org/manifestonly v1.0.0/go.mod " + goSumA + "\n" +
		"example.org/local v1.0.0 " + goSumA + "\n" +
		"example.org/forked v1.0.0 " + goSumA + "\n" +
		"example.org/fork v1.0.1 " + goSumB + "\n" +
		"example.org/nosuffix v1.0.0 " + goSumA + "\n" +
		"example.org/absent v1.0.2/go.mod " + goSumB + "\n"
	type content struct{ h1, module string }
	want := map[string]content{
		"example.org/pinned":   {h1: goSumA},
		"example.org/forked":   {h1: goSumB, module: "example.org/fork@v1.0.1"},
		"example.org/nosuffix": {},
	}

	for name, withSum := range map[string]bool{"with go.sum": true, "without go.sum": false} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "go.mod")
			if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			if withSum {
				if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(sums), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			comps, _, err := GoMod{}.Parse(t.Context(), ParseInput{Dir: dir, Path: path, Content: []byte(manifest), Root: dir})
			if err != nil {
				t.Fatal(err)
			}
			if len(comps) != 6 {
				t.Fatalf("every requirement keeps its identity: got %d components", len(comps))
			}
			for _, c := range comps {
				expected := content{}
				if withSum {
					expected = want[c.Name]
				}
				if c.GoModule == nil || c.GoModule.ContentH1 != expected.h1 || c.GoModule.ContentModule != expected.module {
					t.Errorf("%s content = %+v, want %+v", c.Name, c.GoModule, expected)
				}
			}
		})
	}
}

func TestOwnsbomVersionMovedPastGoReplacementCache(t *testing.T) {
	if ownsbomVersion <= "ownsbom/0.30.0" {
		t.Fatalf("ownsbomVersion = %q, want a version past ownsbom/0.30.0 so cached Go SBOMs regenerate", ownsbomVersion)
	}
}
