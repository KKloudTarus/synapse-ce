package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const composerLicenseLock = `{
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0", "license": ["MIT"]},
    {"name": "guzzlehttp/guzzle", "version": "7.8.1", "license": ["Apache-2.0"]},
    {"name": "acme/dual", "version": "1.2.0", "license": ["Apache-2.0", "MIT"]},
    {"name": "acme/closed", "version": "0.1.0", "license": ["proprietary"]},
    {"name": "acme/none", "version": "0.2.0"},
    {"name": "acme/bad", "version": "0.3.0", "license": ["MIT", 42]}
  ],
  "packages-dev": []
}`

// TestCLIComposerLockLicenses runs the real CLI offline in license mode on a composer.lock that records
// MIT, Apache-2.0, a dual license, a proprietary value, a missing value and a malformed value. The recorded
// licenses must reach the JSON report and the CycloneDX export with the lock as their source. The dual
// license must stay a choice, and the missing, malformed and proprietary values must never become a known
// license.
func TestCLIComposerLockLicenses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "php")
	if err := os.MkdirAll(project, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"composer.json": `{"name":"acme/app","require":{"monolog/monolog":"^3.0","guzzlehttp/guzzle":"^7.0","acme/dual":"^1.0"}}`,
		"composer.lock": composerLicenseLock,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(project, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("json", func(t *testing.T) {
		out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
		if code != 0 {
			t.Fatalf("exit %d\nstderr: %.2000s", code, stderr)
		}
		var report struct {
			ComponentLicenses []struct {
				PURL, License, Category, Verdict, Source string
				Selection                                string `json:"selection_reason"`
				Choice                                   string `json:"recommended_choice"`
				Unknown                                  string `json:"unknown_reason"`
			} `json:"component_licenses"`
			SBOM struct {
				Components []struct {
					PURL            string
					LicenseEvidence []struct{ Value, Source, Path, Expression string }
				}
			} `json:"sbom"`
			Coverage struct{ Total, Detected, Unknown int } `json:"license_coverage"`
		}
		if err := json.Unmarshal(out, &report); err != nil {
			t.Fatalf("decode --json: %v\n%.2000s", err, out)
		}
		type row struct{ license, category, verdict, source string }
		got := map[string]row{}
		for _, c := range report.ComponentLicenses {
			got[c.PURL] = row{c.License, c.Category, c.Verdict, c.Source}
			if c.PURL == "pkg:composer/acme/dual@1.2.0" && (c.Selection != "Lowest-risk valid OR option" || c.Choice == "") {
				t.Errorf("dual license was not evaluated as a choice: selection %q, choice %q", c.Selection, c.Choice)
			}
		}
		want := map[string]row{
			"pkg:composer/monolog/monolog@3.5.0":   {"MIT", "permissive", "allow", "manifest"},
			"pkg:composer/guzzlehttp/guzzle@7.8.1": {"Apache-2.0", "permissive", "allow", "manifest"},
			"pkg:composer/acme/dual@1.2.0":         {"Apache-2.0 OR MIT", "permissive", "allow", "manifest"},
			"pkg:composer/acme/closed@0.1.0":       {"proprietary", "proprietary", "deny", "manifest"},
			"pkg:composer/acme/none@0.2.0":         {"", "unknown", "warn", ""},
			"pkg:composer/acme/bad@0.3.0":          {"", "unknown", "warn", ""},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("component licenses =\n%v\nwant\n%v", got, want)
		}
		evidence := map[string]string{}
		for _, c := range report.SBOM.Components {
			for _, e := range c.LicenseEvidence {
				if e.Source != "manifest" || e.Path != "composer.lock" {
					t.Errorf("%s evidence %+v, want source manifest from composer.lock", c.PURL, e)
				}
				evidence[c.PURL] = e.Value
			}
		}
		if len(evidence) != 4 || evidence["pkg:composer/acme/dual@1.2.0"] != "Apache-2.0 OR MIT" {
			t.Fatalf("lock evidence = %v, want 4 packages with the dual license as one choice", evidence)
		}
		if report.Coverage.Total != 6 || report.Coverage.Detected != 4 || report.Coverage.Unknown != 2 {
			t.Fatalf("license coverage = %+v, want 6 total, 4 detected, 2 unknown", report.Coverage)
		}
	})

	t.Run("cyclonedx", func(t *testing.T) {
		out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
		if code != 0 {
			t.Fatalf("exit %d\nstderr: %.2000s", code, stderr)
		}
		var bom struct {
			BOMFormat  string `json:"bomFormat"`
			Components []struct {
				PURL     string `json:"purl"`
				Licenses []struct {
					License *struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"license"`
					Expression string `json:"expression"`
				} `json:"licenses"`
				Properties []struct{ Name, Value string } `json:"properties"`
			} `json:"components"`
		}
		if err := json.Unmarshal(out, &bom); err != nil || bom.BOMFormat != "CycloneDX" {
			t.Fatalf("decode --sbom: %v\n%.2000s", err, out)
		}
		got := map[string]string{}
		for _, c := range bom.Components {
			var parts []string
			for _, l := range c.Licenses {
				switch {
				case l.Expression != "":
					parts = append(parts, "expression:"+l.Expression)
				case l.License != nil && l.License.ID != "":
					parts = append(parts, "id:"+l.License.ID)
				case l.License != nil:
					parts = append(parts, "name:"+l.License.Name)
				}
			}
			got[c.PURL] = strings.Join(parts, ",")
			for _, p := range c.Properties {
				if p.Name == "synapse:license:evidence" && !strings.Contains(p.Value, `"Path":"composer.lock"`) {
					t.Errorf("%s license evidence %s does not name composer.lock", c.PURL, p.Value)
				}
			}
		}
		want := map[string]string{
			"pkg:composer/monolog/monolog@3.5.0":   "id:MIT",
			"pkg:composer/guzzlehttp/guzzle@7.8.1": "id:Apache-2.0",
			"pkg:composer/acme/dual@1.2.0":         "expression:Apache-2.0 OR MIT",
			"pkg:composer/acme/closed@0.1.0":       "name:proprietary",
			"pkg:composer/acme/none@0.2.0":         "",
			"pkg:composer/acme/bad@0.3.0":          "",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("CycloneDX licenses =\n%v\nwant\n%v", got, want)
		}
	})
}
