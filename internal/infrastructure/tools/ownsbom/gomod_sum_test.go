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

func TestOwnsbomVersionMovedPastGoContentMergeCache(t *testing.T) {
	if ownsbomVersion <= "ownsbom/0.39.0" {
		t.Fatalf("ownsbomVersion = %q, want a version past ownsbom/0.39.0 so cached Go SBOMs regenerate", ownsbomVersion)
	}
}

// No walk order, folder name or number of modules may decide which recorded checksum a module version keeps.
func TestRegistryReconcilesGoContentChecksumsOfSeveralModules(t *testing.T) {
	const own, fork = "example.org/dep v1.0.0 ", "example.org/fork v1.0.1 "
	module := func(replace, sums string) [2]string {
		return [2]string{"module app\n\nrequire example.org/dep v1.0.0\n" + replace, sums}
	}
	toFork := "replace example.org/dep => example.org/fork v1.0.1\n"
	toOtherFork := "replace example.org/dep v1.0.0 => example.org/other v1.0.1\n"
	toItself := "replace example.org/dep => example.org/dep v1.0.0\n"
	toLocal := "replace example.org/dep => ../dep\n"
	sumA, sumB := module("", own+goSumA+"\n"), module("", own+goSumB+"\n")
	noSum, manifestOnly := module("", ""), module("", own[:len(own)-1]+"/go.mod "+goSumB+"\n")
	contradicted := module("", own+goSumA+"\n"+own+goSumB+"\n")
	forked := module(toFork, own+goSumA+"\n"+fork+goSumB+"\n")
	const forkModule = "example.org/fork@v1.0.1"
	for _, tc := range []struct {
		name       string
		modules    [][2]string
		h1, module string
	}{
		{"one module", [][2]string{sumA}, goSumA, ""},
		{"one module with a fork", [][2]string{forked}, goSumB, forkModule},
		{"same sum", [][2]string{sumA, sumA}, goSumA, ""},
		{"different sums", [][2]string{sumA, sumB}, "", ""},
		{"only one module records the sum", [][2]string{noSum, sumA}, goSumA, ""},
		{"the other module records only the manifest", [][2]string{manifestOnly, sumA}, goSumA, ""},
		{"one go.sum contradicts itself", [][2]string{contradicted, sumA}, "", ""},
		{"only one module uses a fork", [][2]string{sumA, forked}, "", ""},
		{"a fork, and no sum for the original", [][2]string{noSum, forked}, "", ""},
		{"a fork without a sum", [][2]string{sumA, module(toFork, own+goSumA+"\n")}, "", ""},
		{"a fork without go.sum", [][2]string{sumA, module(toFork, "")}, "", ""},
		{"only one module uses a local folder", [][2]string{sumA, module(toLocal, own+goSumA+"\n")}, "", ""},
		{"a local folder without go.sum", [][2]string{sumA, module(toLocal, "")}, "", ""},
		{"every module uses a local folder", [][2]string{module(toLocal, own+goSumA+"\n"), module(toLocal, "")}, "", ""},
		{"a replacement by the same version", [][2]string{sumA, module(toItself, own+goSumA+"\n")}, goSumA, ""},
		{"same fork", [][2]string{forked, forked}, goSumB, forkModule},
		{"same fork, one sum", [][2]string{module(toFork, ""), forked}, goSumB, forkModule},
		{"same fork, different sums", [][2]string{forked, module(toFork, fork+goSumA+"\n")}, "", ""},
		{"two forks with the same sum", [][2]string{forked, module(toOtherFork, "example.org/other v1.0.1 "+goSumB+"\n")}, "", ""},
		{"three modules, one sum", [][2]string{noSum, noSum, sumA}, goSumA, ""},
		{"three modules, one different sum", [][2]string{sumA, sumA, sumB}, "", ""},
		{"three modules, two sums and none", [][2]string{noSum, sumA, sumB}, "", ""},
		{"three modules, one fork", [][2]string{sumA, sumA, forked}, "", ""},
		{"three modules, one local folder", [][2]string{noSum, sumA, module(toLocal, "")}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dirs := range [][3]string{{"a", "b", "c"}, {"a", "c", "b"}, {"b", "a", "c"}, {"b", "c", "a"}, {"c", "a", "b"}, {"c", "b", "a"}} {
				files := map[string]string{}
				for i, m := range tc.modules {
					files[dirs[i]+"/go.mod"] = m[0]
					if m[1] != "" {
						files[dirs[i]+"/go.sum"] = m[1]
					}
				}
				_, got := mergedComponent(t, "example.org/dep", files)
				if got.GoModule == nil || got.GoModule.Requirement != "v1.0.0" {
					t.Fatalf("folders %v: module = %+v", dirs, got.GoModule)
				}
				if got.GoModule.ContentH1 != tc.h1 || got.GoModule.ContentModule != tc.module {
					t.Errorf("folders %v: content = (%q, %q), want (%q, %q)", dirs, got.GoModule.ContentH1, got.GoModule.ContentModule, tc.h1, tc.module)
				}
			}
		})
	}
}

// The root go.mod is the build that the inventory describes, so nested modules never change what it records.
func TestRegistryKeepsTheRootModuleContentChecksum(t *testing.T) {
	const require = "module app\n\nrequire example.org/dep v1.0.0\n"
	const toFork = "replace example.org/dep => example.org/fork v1.0.1\n"
	for _, tc := range []struct {
		name, replace, sums, h1, module string
	}{
		{"recorded", "", "example.org/dep v1.0.0 " + goSumA + "\n", goSumA, ""},
		{"not recorded", "", "", "", ""},
		{"fork", toFork, "example.org/fork v1.0.1 " + goSumA + "\n", goSumA, "example.org/fork@v1.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got := mergedComponent(t, "example.org/dep", map[string]string{
				"go.mod": require + tc.replace, "go.sum": tc.sums,
				"a/go.mod": require, "a/go.sum": "example.org/dep v1.0.0 " + goSumB + "\n",
				"z/go.mod": require + "replace example.org/dep => ../dep\n",
			})
			if got.GoModule.ContentH1 != tc.h1 || got.GoModule.ContentModule != tc.module {
				t.Fatalf("content = %+v, want (%q, %q)", got.GoModule, tc.h1, tc.module)
			}
		})
	}
}
