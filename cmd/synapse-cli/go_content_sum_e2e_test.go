package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"
)

const goContentManifest = `module example.org/app

go 1.16

require (
	example.org/pinned v1.0.0
	example.org/parent v1.0.0
	example.org/raiser v1.0.0
	example.org/forked v1.0.0
	example.org/local v1.0.0
	example.org/manifestonly v1.0.0 // indirect
)

replace example.org/forked v1.0.0 => example.org/fork v1.0.1
replace example.org/local => ../local
`

type goContentWant struct {
	h1, module string
}

type goContentOutput struct {
	format    string
	graph     string
	count     int
	checksums int
	got       map[string]goContentWant
	sources   map[string]string
}

func writeGoContentCache(t *testing.T, cache string) string {
	t.Helper()
	write := func(file, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	releases := []struct{ name, version, require string }{
		{"pinned", "v1.0.0", ""},
		{"parent", "v1.0.0", "require example.org/shared v1.0.0"},
		{"raiser", "v1.0.0", "require example.org/shared v1.1.0"},
		{"shared", "v1.0.0", ""},
		{"shared", "v1.1.0", "require example.org/leaf v1.0.0"},
		{"leaf", "v1.0.0", ""},
		{"fork", "v1.0.1", ""},
		{"manifestonly", "v1.0.0", ""},
	}
	var sums strings.Builder
	for _, release := range releases {
		mod := "module example.org/" + release.name + "\n\ngo 1.16\n\n" + release.require + "\n"
		prefix := filepath.Join(cache, "cache", "download", "example.org", release.name, "@v", release.version)
		write(prefix+".mod", mod)
		write(prefix+".info", fmt.Sprintf(`{"Version":%q,"Time":"2021-03-04T00:00:00Z"}`, release.version))
		modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(mod)), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "example.org/%s %s/go.mod %s\n", release.name, release.version, modSum)
	}
	for _, release := range []struct{ name, version string }{
		{"pinned", "v1.0.0"},
		{"parent", "v1.0.0"},
		{"raiser", "v1.0.0"},
		{"shared", "v1.0.0"},
		{"shared", "v1.1.0"},
		{"leaf", "v1.0.0"},
		{"forked", "v1.0.0"},
		{"fork", "v1.0.1"},
		{"local", "v1.0.0"},
	} {
		sum := sha256.Sum256([]byte(release.name + "@" + release.version))
		fmt.Fprintf(&sums, "example.org/%s %s h1:%s\n", release.name, release.version, base64.StdEncoding.EncodeToString(sum[:]))
	}
	return sums.String()
}

func writeGoContentProject(t *testing.T, work, gosum string) string {
	t.Helper()
	write := func(file, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	project := filepath.Join(work, "app")
	write(filepath.Join(project, "go.mod"), goContentManifest)
	write(filepath.Join(work, "local", "go.mod"), "module example.org/local\n\ngo 1.16\n")
	if gosum != "" {
		write(filepath.Join(project, "go.sum"), gosum)
	}
	return project
}

// independentGoSumContent reads exact path@version content sums without the production parser.
func independentGoSumContent(data string) map[string]string {
	sums := map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasSuffix(f[1], "/go.mod") || !strings.HasPrefix(f[1], "v") || !strings.HasPrefix(f[2], "h1:") {
			continue
		}
		sums[f[0]+"@"+f[1]] = f[2]
	}
	return sums
}

func expectedGoContent(sums string) map[string]goContentWant {
	parsed := independentGoSumContent(sums)
	return map[string]goContentWant{
		"pkg:golang/example.org/pinned@v1.0.0":       {h1: parsed["example.org/pinned@v1.0.0"]},
		"pkg:golang/example.org/parent@v1.0.0":       {h1: parsed["example.org/parent@v1.0.0"]},
		"pkg:golang/example.org/raiser@v1.0.0":       {h1: parsed["example.org/raiser@v1.0.0"]},
		"pkg:golang/example.org/shared@v1.1.0":       {h1: parsed["example.org/shared@v1.1.0"]},
		"pkg:golang/example.org/leaf@v1.0.0":         {h1: parsed["example.org/leaf@v1.0.0"]},
		"pkg:golang/example.org/forked@v1.0.0":       {h1: parsed["example.org/fork@v1.0.1"], module: "example.org/fork@v1.0.1"},
		"pkg:golang/example.org/local@v1.0.0":        {},
		"pkg:golang/example.org/manifestonly@v1.0.0": {},
	}
}

func removeGoSumContentLine(sums, path, version string) string {
	var kept []string
	for _, line := range strings.Split(sums, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == path && f[1] == version {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func swapGoSumContentLines(sums, pathA, versionA, pathB, versionB string) string {
	lines := strings.Split(sums, "\n")
	ia, ib := -1, -1
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == pathA && f[1] == versionA {
			ia = i
		}
		if len(f) == 3 && f[0] == pathB && f[1] == versionB {
			ib = i
		}
	}
	if ia < 0 || ib < 0 {
		return sums
	}
	fa, fb := strings.Fields(lines[ia]), strings.Fields(lines[ib])
	lines[ia] = fa[0] + " " + fa[1] + " " + fb[2]
	lines[ib] = fb[0] + " " + fb[1] + " " + fa[2]
	return strings.Join(lines, "\n")
}

func runGoContentJSON(t *testing.T, bin, work, project string) goContentOutput {
	t.Helper()
	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--json: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	var report struct {
		SBOM struct {
			GoModuleGraph string
			Components    []struct {
				PURL     string
				GoModule *struct {
					ContentH1     string
					ContentModule string
				}
				Checksums []struct {
					Algorithm string
					Value     string
				}
			}
		} `json:"sbom"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v", err)
	}
	res := goContentOutput{format: "native", graph: report.SBOM.GoModuleGraph, count: len(report.SBOM.Components), got: map[string]goContentWant{}}
	for _, c := range report.SBOM.Components {
		var w goContentWant
		if c.GoModule != nil {
			w.h1, w.module = c.GoModule.ContentH1, c.GoModule.ContentModule
		}
		res.got[c.PURL] = w
		res.checksums += len(c.Checksums)
	}
	return res
}

func runGoContentCycloneDX(t *testing.T, bin, work, project string) goContentOutput {
	t.Helper()
	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--sbom: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL       string `json:"purl"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
			Hashes []json.RawMessage `json:"hashes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom output: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	res := goContentOutput{format: "CycloneDX", count: len(bom.Components), got: map[string]goContentWant{}, sources: map[string]string{}}
	for _, c := range bom.Components {
		var w goContentWant
		seen := map[string]bool{}
		var source string
		for _, property := range c.Properties {
			switch property.Name {
			case "synapse:go:module-content-h1":
				if seen[property.Name] {
					t.Fatalf("%s has duplicate %s properties", c.PURL, property.Name)
				}
				seen[property.Name] = true
				w.h1 = property.Value
			case "synapse:go:module-content-h1:source":
				if seen[property.Name] {
					t.Fatalf("%s has duplicate %s properties", c.PURL, property.Name)
				}
				seen[property.Name] = true
				source = property.Value
			case "synapse:go:module-content-h1:module":
				if seen[property.Name] {
					t.Fatalf("%s has duplicate %s properties", c.PURL, property.Name)
				}
				seen[property.Name] = true
				w.module = property.Value
			}
		}
		res.got[c.PURL] = w
		res.sources[c.PURL] = source
		res.checksums += len(c.Hashes)
	}
	return res
}

func compareGoContent(out goContentOutput, want map[string]goContentWant) []string {
	var failures []string
	if out.count != len(want) {
		failures = append(failures, fmt.Sprintf("%s: %d components, want %d", out.format, out.count, len(want)))
	}
	for purl, expected := range want {
		actual, ok := out.got[purl]
		if !ok {
			failures = append(failures, fmt.Sprintf("%s: %s is missing", out.format, purl))
			continue
		}
		if actual.h1 != expected.h1 {
			failures = append(failures, fmt.Sprintf("%s: %s content h1 = %q, want %q", out.format, purl, actual.h1, expected.h1))
		}
		if actual.module != expected.module {
			failures = append(failures, fmt.Sprintf("%s: %s content module = %q, want %q", out.format, purl, actual.module, expected.module))
		}
		if out.format == "CycloneDX" {
			wantSource := ""
			if expected.h1 != "" {
				wantSource = "go.sum (recorded, not verified)"
			}
			if out.sources[purl] != wantSource {
				failures = append(failures, fmt.Sprintf("%s: %s content source = %q, want %q", out.format, purl, out.sources[purl], wantSource))
			}
		}
	}
	for purl := range out.got {
		if _, ok := want[purl]; !ok {
			failures = append(failures, fmt.Sprintf("%s: unexpected component %s", out.format, purl))
		}
	}
	slices.Sort(failures)
	return failures
}

func TestOfflineGoModuleContentSums(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	cache := t.TempDir()
	sums := writeGoContentCache(t, cache)
	t.Setenv("GOMODCACHE", cache)
	want := expectedGoContent(sums)

	t.Run("with go.sum", func(t *testing.T) {
		work := t.TempDir()
		project := writeGoContentProject(t, work, sums)
		native := runGoContentJSON(t, bin, work, project)
		if native.graph != "complete" || native.checksums != 0 {
			t.Fatalf("native: graph=%q checksums=%d, want complete and 0", native.graph, native.checksums)
		}
		if failures := compareGoContent(native, want); len(failures) != 0 {
			t.Fatalf("native content sums mismatch:\n%s", strings.Join(failures, "\n"))
		}
		cdx := runGoContentCycloneDX(t, bin, work, project)
		if cdx.checksums != 0 {
			t.Fatalf("CycloneDX hashes = %d, want 0", cdx.checksums)
		}
		if failures := compareGoContent(cdx, want); len(failures) != 0 {
			t.Fatalf("CycloneDX content sums mismatch:\n%s", strings.Join(failures, "\n"))
		}
	})

	t.Run("without go.sum", func(t *testing.T) {
		work := t.TempDir()
		project := writeGoContentProject(t, work, "")
		wantDeclared := map[string]goContentWant{
			"pkg:golang/example.org/pinned@v1.0.0":       {},
			"pkg:golang/example.org/parent@v1.0.0":       {},
			"pkg:golang/example.org/raiser@v1.0.0":       {},
			"pkg:golang/example.org/forked@v1.0.0":       {},
			"pkg:golang/example.org/local@v1.0.0":        {},
			"pkg:golang/example.org/manifestonly@v1.0.0": {},
		}
		native := runGoContentJSON(t, bin, work, project)
		if native.graph != "incomplete" || native.checksums != 0 {
			t.Fatalf("native: graph=%q checksums=%d, want incomplete and 0", native.graph, native.checksums)
		}
		if failures := compareGoContent(native, wantDeclared); len(failures) != 0 {
			t.Fatalf("native without go.sum mismatch:\n%s", strings.Join(failures, "\n"))
		}
		cdx := runGoContentCycloneDX(t, bin, work, project)
		if cdx.checksums != 0 {
			t.Fatalf("CycloneDX hashes = %d, want 0", cdx.checksums)
		}
		if failures := compareGoContent(cdx, wantDeclared); len(failures) != 0 {
			t.Fatalf("CycloneDX without go.sum mismatch:\n%s", strings.Join(failures, "\n"))
		}
	})

	t.Run("deleted content line fails comparison", func(t *testing.T) {
		mutated := removeGoSumContentLine(sums, "example.org/pinned", "v1.0.0")
		if mutated == sums || !strings.Contains(mutated, "example.org/pinned v1.0.0/go.mod") {
			t.Fatal("mutation did not remove exactly one content sum line")
		}
		work := t.TempDir()
		project := writeGoContentProject(t, work, mutated)
		for name, run := range map[string]func(*testing.T, string, string, string) goContentOutput{
			"native": runGoContentJSON, "CycloneDX": runGoContentCycloneDX,
		} {
			out := run(t, bin, work, project)
			if out.count != len(want) {
				t.Fatalf("%s component count changed: %d, want %d", name, out.count, len(want))
			}
			failures := compareGoContent(out, want)
			if len(failures) == 0 {
				t.Fatalf("%s comparison passed after deleting a content sum", name)
			}
			if !strings.Contains(strings.Join(failures, "\n"), "example.org/pinned@v1.0.0") {
				t.Fatalf("%s failure did not name the missing sum:\n%s", name, strings.Join(failures, "\n"))
			}
		}
	})

	t.Run("swapped content lines fail comparison", func(t *testing.T) {
		mutated := swapGoSumContentLines(sums, "example.org/pinned", "v1.0.0", "example.org/parent", "v1.0.0")
		if mutated == sums {
			t.Fatal("mutation did not swap two content sums")
		}
		work := t.TempDir()
		project := writeGoContentProject(t, work, mutated)
		for name, run := range map[string]func(*testing.T, string, string, string) goContentOutput{
			"native": runGoContentJSON, "CycloneDX": runGoContentCycloneDX,
		} {
			out := run(t, bin, work, project)
			if out.count != len(want) {
				t.Fatalf("%s component count changed: %d, want %d", name, out.count, len(want))
			}
			failures := compareGoContent(out, want)
			if len(failures) == 0 {
				t.Fatalf("%s comparison passed after swapping two content sums", name)
			}
			if !strings.Contains(strings.Join(failures, "\n"), "example.org/pinned@v1.0.0") || !strings.Contains(strings.Join(failures, "\n"), "example.org/parent@v1.0.0") {
				t.Fatalf("%s failure did not name both mismatched sums:\n%s", name, strings.Join(failures, "\n"))
			}
		}
	})
}
