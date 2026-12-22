package sca

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestSPDXExpression(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// Valid expressions keep their text.
		{"MIT", "MIT"},
		{"Apache-2.0 OR MIT", "Apache-2.0 OR MIT"},
		{"(MIT AND BSD-3-Clause) OR ISC", "(MIT AND BSD-3-Clause) OR ISC"},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"},
		{"(GPL-2.0-only WITH Classpath-exception-2.0) OR MIT", "(GPL-2.0-only WITH Classpath-exception-2.0) OR MIT"},
		{"GPL-2.0+ OR EPL-1.0+", "GPL-2.0+ OR EPL-1.0+"},
		{"BSD-3-Clause-No-Nuclear-License OR any-OSI", "BSD-3-Clause-No-Nuclear-License OR any-OSI"},
		{"LicenseRef-acme OR MIT", "LicenseRef-acme OR MIT"},
		{"mit OR apache-2.0", "MIT OR Apache-2.0"},
		// Anything else is a reference, and the choice stays.
		{"proprietary OR MIT", "LicenseRef-proprietary OR MIT"},
		{"(Apache License 2.0) OR MIT", "LicenseRef-Apache-License-2.0-" + hash12("Apache License 2.0") + " OR MIT"},
		{"(Acme (EU) Terms) OR MIT", "LicenseRef-Acme--EU--Terms-" + hash12("Acme (EU) Terms") + " OR MIT"},
		{"(MIT OR CustomThing)", "(MIT OR LicenseRef-CustomThing)"},
		{"(MIT OR NONE)", "(MIT OR LicenseRef-NONE)"},
		{"BSD-UNSPECIFIED", "LicenseRef-BSD-UNSPECIFIED"},
		{"(proprietary OR MIT) AND ISC", "(LicenseRef-proprietary OR MIT) AND ISC"},
		{"GPL-2.0-only WITH made-up-exception", "LicenseRef-GPL-2.0-only-WITH-made-up-exception-" + hash12("GPL-2.0-only WITH made-up-exception")},
		{"MIT/Custom", "LicenseRef-MIT-Custom-" + hash12("MIT/Custom")},
		{"MIT) OR (ISC", "LicenseRef-MIT--OR--ISC-" + hash12("MIT) OR (ISC")},
		{"MIT OR  OR ISC", "LicenseRef-MIT-OR--OR-ISC-" + hash12("MIT OR  OR ISC")},
		// References stay valid and distinct whatever the value holds.
		{"许可证甲", "LicenseRef-" + hash12("许可证甲")},
		{"许可证乙", "LicenseRef-" + hash12("许可证乙")},
		{"许可证甲 1.0", "LicenseRef-1.0-" + hash12("许可证甲 1.0")},
		{"Foo Bar", "LicenseRef-Foo-Bar-" + hash12("Foo Bar")},
		{"Foo-Bar", "LicenseRef-Foo-Bar"},
		{"acme", "LicenseRef-acme"}, // the SPDX spelling of the same name
		{"LicenseRef-acme", "LicenseRef-acme"},
		{"LicenseRef-Acme Terms", "LicenseRef-Acme-Terms-" + hash12("Acme Terms")},
		{"-acme-", "LicenseRef-acme-" + hash12("-acme-")},
		{"LicenseRef-", "LicenseRef-" + hash12("")},
	} {
		if got := spdxExpression(tc.in, nil); got != tc.want {
			t.Errorf("spdxExpression(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Every listed identifier stays that identifier in all three exports, whatever license policy makes of it.
func TestListedLicensesKeepTheirIdentifierInEveryExport(t *testing.T) {
	for _, id := range strings.Fields(spdxLicenseList) {
		doc := &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Licenses: []sbom.License{{Name: id}}}}}
		for _, scanned := range []bool{false, true} { // a scan without license policy keeps only the declared name
			if scanned {
				if _, err := license.New().Scan(t.Context(), doc); err != nil {
					t.Fatal(err)
				}
			}
			c := doc.Components[0]
			cdx := cdxLicenses(c)
			if len(cdx) != 1 || cdx[0].License == nil || cdx[0].License.ID != id || spdxLicense(c, nil) != id || spdx3License(c) != id {
				t.Errorf("%s, scanned %v: CycloneDX = %+v, SPDX 2.3 = %q, SPDX 3.0.1 = %q", id, scanned, cdx, spdxLicense(c, nil), spdx3License(c))
			}
		}
	}
}

// A value SPDX does not list is a name in CycloneDX and a defined reference in SPDX, never an identifier.
func TestUnlistedLicensesAreNeverPresentedAsListed(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "a", Licenses: []sbom.License{{Name: "BSD"}}},
		{Name: "b", Licenses: []sbom.License{{Name: "许可证甲"}}},
		{Name: "c", Licenses: []sbom.License{{Name: "许可证乙"}}},
	}}
	if _, err := license.New().Scan(t.Context(), doc); err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, c := range doc.Components {
		ref := spdxLicense(c, nil)
		if cdx := cdxLicenses(c); len(cdx) != 1 || cdx[0].License == nil || cdx[0].License.ID != "" || cdx[0].License.Name == "" {
			t.Errorf("%s: CycloneDX = %+v, want a name", c.Name, cdx)
		}
		if !strings.HasPrefix(ref, "LicenseRef-") || slices.Contains(refs, ref) || spdx3License(c) != ref {
			t.Errorf("%s: SPDX 2.3 = %q, SPDX 3.0.1 = %q, others = %q", c.Name, ref, spdx3License(c), refs)
		}
		refs = append(refs, ref)
	}
	out := buildSPDX(doc, "app", time.Unix(0, 0).UTC())
	if infos := out.HasExtractedLicensingInfos; len(infos) != 3 {
		t.Errorf("SPDX 2.3 defines %+v, want each of %q", infos, refs)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := spdxSchema(t).Validate(document); err != nil {
		t.Errorf("SPDX 2.3 document is invalid: %v", err)
	}
}

// Each package manager's declared license is scanned by the real policy and exported in every format.
func TestDeclaredLicensesExportOnlyValidSPDX(t *testing.T) {
	composer := func(declared string) string {
		return `{"packages":[{"name":"acme/pkg","version":"1.0.0","license":` + declared + `}]}`
	}
	for _, tc := range []struct {
		name, lock string
		parser     ownsbom.EcosystemParser
		cdx        []cdxOutLicense
		spdx       string
		refs       map[string]string
		verdicts   map[string]string
	}{
		{name: "composer proprietary choice", parser: ownsbom.Composer{}, lock: composer(`["proprietary","MIT"]`),
			cdx: []cdxOutLicense{{Expression: "LicenseRef-proprietary OR MIT"}}, spdx: "LicenseRef-proprietary OR MIT",
			refs: map[string]string{"LicenseRef-proprietary": "proprietary"}, verdicts: map[string]string{"proprietary OR MIT": "allow"}},
		{name: "composer license name choice", parser: ownsbom.Composer{}, lock: composer(`["Apache License 2.0","MIT"]`),
			cdx: []cdxOutLicense{{Expression: "LicenseRef-Apache-License-2.0-" + hash12("Apache License 2.0") + " OR MIT"}}, spdx: "LicenseRef-Apache-License-2.0-" + hash12("Apache License 2.0") + " OR MIT",
			refs: map[string]string{"LicenseRef-Apache-License-2.0-" + hash12("Apache License 2.0"): "Apache License 2.0"}, verdicts: map[string]string{"(Apache License 2.0) OR MIT": "allow"}},
		{name: "composer valid choice", parser: ownsbom.Composer{}, lock: composer(`["GPL-3.0-only","MIT"]`),
			cdx: []cdxOutLicense{{Expression: "GPL-3.0-only OR MIT"}}, spdx: "GPL-3.0-only OR MIT", verdicts: map[string]string{"GPL-3.0-only OR MIT": "allow"}},
		{name: "composer proprietary", parser: ownsbom.Composer{}, lock: composer(`["proprietary"]`),
			cdx: []cdxOutLicense{{License: &cdxOutLicenseID{Name: "proprietary"}}}, spdx: "LicenseRef-proprietary",
			refs: map[string]string{"LicenseRef-proprietary": "proprietary"}, verdicts: map[string]string{"proprietary": "deny"}},
		{name: "composer slash", parser: ownsbom.Composer{}, lock: composer(`["MIT/GPL-3.0-only"]`),
			cdx: []cdxOutLicense{{License: &cdxOutLicenseID{Name: "MIT/GPL-3.0-only"}}}, spdx: "LicenseRef-MIT-GPL-3.0-only-" + hash12("MIT/GPL-3.0-only"),
			refs:     map[string]string{"LicenseRef-MIT-GPL-3.0-only-" + hash12("MIT/GPL-3.0-only"): "MIT/GPL-3.0-only"},
			verdicts: map[string]string{"MIT": "allow", "GPL-3.0-only": "deny"}},
		{name: "npm slash", parser: ownsbom.NPM{},
			lock: `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/pkg":{"version":"1.0.0","license":"MIT/GPL-3.0-only"}}}`,
			cdx:  []cdxOutLicense{{License: &cdxOutLicenseID{Name: "MIT/GPL-3.0-only"}}}, spdx: "LicenseRef-MIT-GPL-3.0-only-" + hash12("MIT/GPL-3.0-only"),
			refs:     map[string]string{"LicenseRef-MIT-GPL-3.0-only-" + hash12("MIT/GPL-3.0-only"): "MIT/GPL-3.0-only"},
			verdicts: map[string]string{"MIT": "allow", "GPL-3.0-only": "deny"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comps, _, err := tc.parser.Parse(t.Context(), ownsbom.ParseInput{Content: []byte(tc.lock)})
			if err != nil {
				t.Fatal(err)
			}
			for len(comps) > 0 && len(comps[0].Licenses) == 0 {
				comps = comps[1:] // the npm root package declares none
			}
			if len(comps) != 1 {
				t.Fatalf("components = %+v", comps)
			}
			doc := &sbom.SBOM{Components: comps}
			// Without a license scan the value is still only a declared name, and the export must stay valid.
			for _, scanned := range []bool{false, true} {
				if scanned {
					findings, err := license.New().Scan(t.Context(), doc)
					if err != nil {
						t.Fatal(err)
					}
					verdicts := map[string]string{}
					for _, f := range findings {
						verdicts[f.License] = string(f.Verdict)
					}
					if !reflect.DeepEqual(verdicts, tc.verdicts) {
						t.Errorf("policy = %v, want %v", verdicts, tc.verdicts)
					}
				}
				got := buildSPDX(doc, "app", time.Unix(0, 0).UTC())
				if cdx := cdxLicenses(doc.Components[0]); !reflect.DeepEqual(cdx, tc.cdx) {
					raw, _ := json.Marshal(cdx)
					t.Errorf("scanned %v: CycloneDX licenses = %s", scanned, raw)
				}
				if pkg := got.Packages[1]; pkg.LicenseDeclared != tc.spdx || pkg.LicenseConcluded != tc.spdx {
					t.Errorf("scanned %v: SPDX 2.3 license = %q, want %q", scanned, pkg.LicenseDeclared, tc.spdx)
				}
				refs := map[string]string{}
				for _, info := range got.HasExtractedLicensingInfos {
					refs[info.LicenseID] = info.ExtractedText
				}
				if len(refs) != len(tc.refs) || len(refs) > 0 && !reflect.DeepEqual(refs, tc.refs) {
					t.Errorf("scanned %v: SPDX 2.3 license definitions = %v, want %v", scanned, refs, tc.refs)
				}
				if got := strings.Trim(spdx3License(doc.Components[0]), "()"); got != tc.spdx {
					t.Errorf("scanned %v: SPDX 3.0.1 license = %q, want %q", scanned, got, tc.spdx)
				}
			}
		})
	}
}

// The parts of one slash value stay one recorded value beside other statements, and a comma list stays a list.
func TestSlashValueIsExportedAsRecorded(t *testing.T) {
	ref := func(value string) string { return spdxLicenseRef(value, nil) }
	for _, tc := range []struct {
		name string
		raw  []string
		cdx  []cdxOutLicense
		spdx string
	}{
		{"beside another license", []string{"MIT/GPL-3.0-only", "ISC"},
			[]cdxOutLicense{{License: &cdxOutLicenseID{Name: "MIT/GPL-3.0-only"}}, {License: &cdxOutLicenseID{ID: "ISC"}}}, ref("MIT/GPL-3.0-only") + " AND ISC"},
		{"a part recorded on its own too", []string{"MIT", "MIT/GPL-3.0-only"},
			[]cdxOutLicense{{License: &cdxOutLicenseID{ID: "MIT"}}, {License: &cdxOutLicenseID{Name: "MIT/GPL-3.0-only"}}}, "MIT AND " + ref("MIT/GPL-3.0-only")},
		{"a part without a listed identifier", []string{"MIT/BSD"}, []cdxOutLicense{{License: &cdxOutLicenseID{Name: "MIT/BSD"}}}, ref("MIT/BSD")},
		{"comma list", []string{"MIT, ISC"}, []cdxOutLicense{{License: &cdxOutLicenseID{ID: "MIT"}}, {License: &cdxOutLicenseID{ID: "ISC"}}}, "MIT AND ISC"},
		{"license address", []string{"https://opensource.org/licenses/MIT"}, []cdxOutLicense{{License: &cdxOutLicenseID{ID: "MIT"}}}, "MIT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c sbom.Component
			c.Name = "pkg"
			for _, raw := range tc.raw {
				c.Licenses = append(c.Licenses, sbom.License{Name: raw, RawValue: raw})
			}
			doc := &sbom.SBOM{Components: []sbom.Component{c}}
			if _, err := license.New().Scan(t.Context(), doc); err != nil {
				t.Fatal(err)
			}
			c = doc.Components[0]
			if got := cdxLicenses(c); !reflect.DeepEqual(got, tc.cdx) {
				raw, _ := json.Marshal(got)
				t.Errorf("CycloneDX licenses = %s", raw)
			}
			if spdxLicense(c, nil) != tc.spdx || spdx3License(c) != tc.spdx {
				t.Errorf("SPDX 2.3 = %q, SPDX 3.0.1 = %q, want %q", spdxLicense(c, nil), spdx3License(c), tc.spdx)
			}
		})
	}
}

// The list must come from a release: these identifiers were only on the unreleased main branch.
func TestSPDXListHoldsReleasedIdentifiers(t *testing.T) {
	if len(spdxLicenseIDs) != 740 || len(spdxExceptionIDs) != 86 {
		t.Errorf("list holds %d licenses and %d exceptions, want 740 and 86", len(spdxLicenseIDs), len(spdxExceptionIDs))
	}
	for _, id := range []string{"BaKoMa", "HPND-X11", "PDL-Japan-1.0", "MIT-kdevelop-ideal", "BSD-3-Clause-pos-unchanged"} {
		if _, listed := spdxLicenseID(id); listed {
			t.Errorf("%s is not in a released SPDX License List", id)
		}
	}
}
