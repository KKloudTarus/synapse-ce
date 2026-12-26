package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// gemPlatformLock has a source build of nokogiri that needs mini_portile2 next to precompiled builds that do
// not, a java build of google-protobuf that alone needs ffi, and an android build of sass-embedded for which
// google-protobuf ships no build.
const gemPlatformLock = `GEM
  remote: https://rubygems.org/
  specs:
    bigdecimal (4.0.1)
    bigdecimal (4.0.1-java)
    ffi (1.17.3)
    ffi (1.17.3-java)
    google-protobuf (4.33.4)
      bigdecimal
      rake (>= 13)
    google-protobuf (4.33.4-java)
      bigdecimal
      ffi (~> 1)
    google-protobuf (4.33.4-x86_64-linux-musl)
      bigdecimal
      rake (>= 13)
    mini_portile2 (2.8.9)
    nokogiri (1.19.5)
      mini_portile2 (~> 2.8.2)
      racc (~> 1.4)
    nokogiri (1.19.5-java)
      racc (~> 1.4)
    nokogiri (1.19.5-x86_64-linux-musl)
      racc (~> 1.4)
    racc (1.8.1)
    racc (1.8.1-java)
    rake (13.3.1)
    sass-embedded (1.97.2-aarch64-linux-android)
      google-protobuf (~> 4.31)
    sass-embedded (1.97.2-x86_64-linux-musl)
      google-protobuf (~> 4.31)

PLATFORMS
  aarch64-linux-android
  java
  ruby
  x86_64-linux-musl

DEPENDENCIES
  nokogiri
  sass-embedded

BUNDLED WITH
   2.6.9
`

// gemEdgesFromCycloneDX returns the gem-to-gem edges of a CycloneDX document, keyed by the dependent's PURL.
func gemEdgesFromCycloneDX(t *testing.T, out []byte) map[string][]string {
	t.Helper()
	var bom struct {
		Components []struct {
			BOMRef string `json:"bom-ref"`
			PURL   string `json:"purl"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom output: %v", err)
	}
	purl := map[string]string{}
	for _, c := range bom.Components {
		purl[c.BOMRef] = c.PURL
	}
	edges := map[string][]string{}
	for _, d := range bom.Dependencies {
		from := purl[d.Ref]
		if !strings.HasPrefix(from, "pkg:gem/") {
			continue
		}
		for _, to := range d.DependsOn {
			if p := purl[to]; strings.HasPrefix(p, "pkg:gem/") {
				edges[from] = append(edges[from], p)
			}
		}
		slices.Sort(edges[from])
	}
	return edges
}

func TestCLIGemPlatformBuildsKeepTheirOwnDependencies(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	if err := os.MkdirAll(project, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "Gemfile.lock"), []byte(gemPlatformLock), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
	if code != 0 {
		t.Fatalf("--sbom exit %d, stderr:\n%s", code, stderr)
	}
	g := func(s string) string { return "pkg:gem/" + s }
	want := map[string][]string{
		g("google-protobuf@4.33.4"):                     {g("bigdecimal@4.0.1"), g("rake@13.3.1")},
		g("google-protobuf@4.33.4-java"):                {g("bigdecimal@4.0.1-java"), g("ffi@1.17.3-java")},
		g("google-protobuf@4.33.4-x86_64-linux-musl"):   {g("bigdecimal@4.0.1"), g("rake@13.3.1")},
		g("nokogiri@1.19.5"):                            {g("mini_portile2@2.8.9"), g("racc@1.8.1")},
		g("nokogiri@1.19.5-java"):                       {g("racc@1.8.1-java")},
		g("nokogiri@1.19.5-x86_64-linux-musl"):          {g("racc@1.8.1")},
		g("sass-embedded@1.97.2-aarch64-linux-android"): {g("google-protobuf@4.33.4")},
		g("sass-embedded@1.97.2-x86_64-linux-musl"):     {g("google-protobuf@4.33.4-x86_64-linux-musl")},
	}
	got := gemEdgesFromCycloneDX(t, out)
	if !reflect.DeepEqual(got, want) {
		for ref, deps := range want {
			if !slices.Equal(got[ref], deps) {
				t.Errorf("%s depends on %v, want %v", ref, got[ref], deps)
			}
		}
		for ref, deps := range got {
			if _, ok := want[ref]; !ok {
				t.Errorf("unexpected dependent %s -> %v", ref, deps)
			}
		}
	}
}
