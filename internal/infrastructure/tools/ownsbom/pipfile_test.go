package ownsbom

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestPipfileIncludesCustomCategories(t *testing.T) {
	const metadata = `"_meta": {"version": {"version": "==0.0.1"}}`
	const defaults = `"default": {"Shared_Name": {"version": "==1.0.0"}}`
	const develop = `"develop": {"lint": {"version": "==2.0.0"}}`
	const docs = `"docs": {"shared-name": {"version": "==1.0.0"}, "Docs_Tool": {"version": "==3.0.0"}}`
	const deploy = `"deploy": {"docs-tool": {"version": "==3.0.0", "hashes": ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}, "lint": {"version": "==2.0.0"}, "deploy-tool": {"version": "==4.0.0"}, "unpinned": {"version": "*"}}`
	parse := func(parts string) []sbom.Component {
		t.Helper()
		items, deps, err := (Pipfile{}).Parse(t.Context(), ParseInput{Path: "Pipfile.lock", Content: []byte("{" + parts + "}")})
		if err != nil || len(deps) != 0 {
			t.Fatalf("parse returned dependencies %v or error %v", deps, err)
		}
		return items
	}
	items := parse(metadata + "," + defaults + "," + develop + "," + docs + "," + deploy)
	if len(items) != 4 {
		t.Fatalf("got %d components, want 4: %+v", len(items), items)
	}
	want := map[string]string{
		"pkg:pypi/shared-name@1.0.0": sbom.ScopeProduction,
		"pkg:pypi/lint@2.0.0":        sbom.ScopeDevelopment,
		"pkg:pypi/docs-tool@3.0.0":   sbom.ScopeUnknown,
		"pkg:pypi/deploy-tool@4.0.0": sbom.ScopeUnknown,
	}
	for _, c := range items {
		if want[c.PURL] == "" || c.Scope != want[c.PURL] {
			t.Errorf("%s scope = %q, want %q", c.PURL, c.Scope, want[c.PURL])
		}
		if c.Name == "docs-tool" && len(c.Checksums) != 1 {
			t.Errorf("docs-tool hashed artifact missing: %+v", c.Checksums)
		}
	}
	reordered := parse(deploy + "," + docs + "," + develop + "," + defaults + "," + metadata)
	if !reflect.DeepEqual(items, reordered) {
		t.Errorf("category order changed the resulting inventory")
	}
}

func TestPipfileCustomCategoryShapes(t *testing.T) {
	parse := func(lock string) ([]sbom.Component, error) {
		items, _, err := (Pipfile{}).Parse(t.Context(), ParseInput{Path: "Pipfile.lock", Content: []byte(lock)})
		return items, err
	}
	const defaults = `{"default": {"requests": {"version": "==2.31.0"}}, `
	for _, value := range []string{`"text"`, `7`, `true`, `null`, `["requests"]`} {
		items, err := parse(defaults + `"extra": ` + value + `}`)
		if err != nil || len(items) != 1 || items[0].Name != "requests" {
			t.Errorf("top-level value %s: components %+v, error %v", value, items, err)
		}
	}
	if _, err := parse(defaults + `"docs": {"sphinx": "==7.0.0"}}`); err == nil {
		t.Error("a malformed package in a custom category was dropped silently")
	}
}

const pipfileLockFixture = `{
  "_meta": {"hash": {"sha256": "abc"}},
  "default": {
    "requests": {"version": "==2.31.0", "hashes": ["sha256:x"]},
    "Django": {"version": "==4.2.0"},
    "somevcs": {"git": "https://example.com/x.git", "ref": "abc"}
  },
  "develop": {
    "pytest": {"version": "==7.4.0"}
  }
}`

func TestPipfileParse(t *testing.T) {
	comps, deps, err := Pipfile{}.Parse(context.Background(), ParseInput{Path: "Pipfile.lock", Content: []byte(pipfileLockFixture)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if deps != nil {
		t.Errorf("components only (no edges); want nil deps, got %v", deps)
	}
	byName := map[string]sbom.Component{}
	for _, c := range comps {
		byName[c.Name] = c
	}
	// "==" stripped → bare version + pkg:pypi PURL; default → production.
	if c := byName["requests"]; c.Version != "2.31.0" || c.PURL != "pkg:pypi/requests@2.31.0" || c.Scope != sbom.ScopeProduction {
		t.Errorf("requests = %+v, want 2.31.0 / pkg:pypi/requests@2.31.0 / production", c)
	}
	// the "sha256:<hex>" hash is captured as a SHA256 component Checksum; a package with no hashes has none.
	if ck := byName["requests"].Checksums; len(ck) != 1 || ck[0].Algorithm != "SHA256" || ck[0].Value != "x" {
		t.Errorf("requests checksum = %+v, want [{SHA256 x}]", ck)
	}
	if ck := byName["django"].Checksums; len(ck) != 0 {
		t.Errorf("django has no hashes, want no checksum, got %+v", ck)
	}
	// PEP 503 normalization: Django → django.
	if c := byName["django"]; c.Version != "4.2.0" {
		t.Errorf("Django must normalize to django @4.2.0, got %+v", c)
	}
	// develop → development scope.
	if c := byName["pytest"]; c.Version != "7.4.0" || c.Scope != sbom.ScopeDevelopment {
		t.Errorf("pytest = %+v, want 7.4.0 / development", c)
	}
	// a VCS/editable entry (no concrete version) is skipped.
	if _, ok := byName["somevcs"]; ok {
		t.Error("a VCS entry with no concrete version must be skipped")
	}
	if len(comps) != 3 {
		t.Fatalf("want 3 components (requests, django, pytest), got %d: %+v", len(comps), comps)
	}
}

func TestPipfileRejectsBadJSON(t *testing.T) {
	if _, _, err := (Pipfile{}).Parse(context.Background(), ParseInput{Path: "Pipfile.lock", Content: []byte("{not json")}); err == nil {
		t.Error("malformed Pipfile.lock must fail closed")
	}
}

// A crafted lockfile can repeat one hash millions of times, and each copy would stay in memory for the scan.
func TestPythonHashesAreKeptOnce(t *testing.T) {
	got := pyHashChecksums([]string{"sha256:aa", "sha256:bb", "SHA256: aa", "sha256:aa", "sha512:aa", "sha256:", "aa"})
	want := []sbom.Checksum{{Algorithm: "SHA256", Value: "aa"}, {Algorithm: "SHA256", Value: "bb"}, {Algorithm: "SHA512", Value: "aa"}}
	if !slices.Equal(got, want) {
		t.Fatalf("checksums = %+v, want %+v", got, want)
	}
}
