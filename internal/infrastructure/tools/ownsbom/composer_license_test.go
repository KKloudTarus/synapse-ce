package ownsbom

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestComposerLicense(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{name: "missing", raw: "", want: ""},
		{name: "null", raw: `null`, want: ""},
		{name: "empty array", raw: `[]`, want: ""},
		{name: "one identifier", raw: `["MIT"]`, want: "MIT"},
		{name: "string form", raw: `"Apache-2.0"`, want: "Apache-2.0"},
		{name: "surrounding space", raw: `["  MIT  "]`, want: "MIT"},
		{name: "two identifiers are a choice", raw: `["Apache-2.0","MIT"]`, want: "Apache-2.0 OR MIT"},
		{name: "duplicate entries collapse", raw: `["MIT","MIT"]`, want: "MIT"},
		{name: "expression entry keeps its grouping", raw: `["GPL-2.0-only WITH Classpath-exception-2.0","MIT"]`, want: "(GPL-2.0-only WITH Classpath-exception-2.0) OR MIT"},
		{name: "parenthesised entry is not wrapped twice", raw: `["(MIT AND BSD-3-Clause)","ISC"]`, want: "(MIT AND BSD-3-Clause) OR ISC"},
		{name: "proprietary stays as written", raw: `["proprietary"]`, want: "proprietary"},
		{name: "number is invalid", raw: `42`, want: ""},
		{name: "object is invalid", raw: `{"type":"MIT"}`, want: ""},
		{name: "a non-string entry voids the whole choice", raw: `["MIT",42]`, want: ""},
		{name: "an empty entry voids the whole choice", raw: `["MIT",""]`, want: ""},
		{name: "a control character voids the value", raw: `["MIT\u0007"]`, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := composerLicense(json.RawMessage(tc.raw)); got != tc.want {
				t.Fatalf("composerLicense(%s) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestComposerParseRecordsLockLicenses checks that each package carries the license composer.lock records,
// with the lock as its manifest source, and that packages with no usable value stay without one.
func TestComposerParseRecordsLockLicenses(t *testing.T) {
	root := t.TempDir()
	lock := `{
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0", "license": ["MIT"]},
    {"name": "acme/dual", "version": "1.2.0", "license": ["Apache-2.0", "MIT"]},
    {"name": "acme/closed", "version": "0.1.0", "license": ["proprietary"]},
    {"name": "acme/none", "version": "0.2.0"},
    {"name": "acme/bad", "version": "0.3.0", "license": ["MIT", 42]}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "10.5.0", "license": ["BSD-3-Clause"]}
  ]
}`
	path := filepath.Join(root, "app", "composer.lock")
	comps, _, err := Composer{}.Parse(context.Background(), ParseInput{Root: root, Path: path, Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]sbom.Component{}
	for _, c := range comps {
		byName[c.Name] = c
	}
	for _, tc := range []struct {
		name, want, expression string
	}{
		{name: "monolog/monolog", want: "MIT"},
		{name: "acme/dual", want: "Apache-2.0 OR MIT", expression: "Apache-2.0 OR MIT"},
		{name: "acme/closed", want: "proprietary"},
		{name: "phpunit/phpunit", want: "BSD-3-Clause"},
	} {
		c := byName[tc.name]
		if len(c.Licenses) != 1 || c.Licenses[0].Name != tc.want || c.Licenses[0].RawValue != tc.want {
			t.Errorf("%s licenses = %+v, want one %q", tc.name, c.Licenses, tc.want)
			continue
		}
		if c.LicenseSource != sbom.LicenseSourceManifest || c.LicenseConfidence != "declared" {
			t.Errorf("%s source = %q/%q, want manifest/declared", tc.name, c.LicenseSource, c.LicenseConfidence)
		}
		want := sbom.LicenseEvidence{Value: tc.want, Source: sbom.LicenseSourceManifest, Path: "app/composer.lock", Expression: tc.expression}
		if len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0] != want {
			t.Errorf("%s evidence = %+v, want [%+v]", tc.name, c.LicenseEvidence, want)
		}
	}
	for _, name := range []string{"acme/none", "acme/bad"} {
		c := byName[name]
		if len(c.Licenses) != 0 || len(c.LicenseEvidence) != 0 || c.LicenseSource != "" {
			t.Errorf("%s gained a license from a missing or invalid value: %+v / %+v / %q", name, c.Licenses, c.LicenseEvidence, c.LicenseSource)
		}
	}
}
