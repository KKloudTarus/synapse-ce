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
	example.org/missing v1.0.0
)

replace example.org/local => ../local
replace example.org/forked v1.0.0 => example.org/fork v1.0.1
`
	sums := "example.org/pinned v1.0.0 " + goSumA + "\n" +
		"example.org/pinned v1.0.0/go.mod " + goSumB + "\n" +
		"example.org/pinned v0.9.0 " + goSumB + "\n" +
		"example.org/manifestonly v1.0.0/go.mod " + goSumA + "\n" +
		"example.org/local v1.0.0 " + goSumA + "\n" +
		"example.org/forked v1.0.0 " + goSumA + "\n" +
		"example.org/fork v1.0.1 " + goSumB + "\n"
	want := map[string]string{"example.org/pinned": goSumA}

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
			if len(comps) != 5 {
				t.Fatalf("every requirement keeps its identity: got %d components", len(comps))
			}
			for _, c := range comps {
				expected := ""
				if withSum {
					expected = want[c.Name]
				}
				if c.GoModule == nil || c.GoModule.ContentH1 != expected {
					t.Errorf("%s content checksum = %+v, want %q", c.Name, c.GoModule, expected)
				}
			}
		})
	}
}
