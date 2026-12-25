package licensetext

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestNoticeName(t *testing.T) {
	cases := []struct {
		name  string
		ok    bool
		scope string
		code  bool
	}{
		{"LICENSE", true, "", true},
		{"COPYING", true, "", true},
		{"UNLICENSE", true, "", true},
		{"LICENSE.md", true, "", true},
		{"licence.txt", true, "", true},
		{"LICENSE-MIT", true, "", true},
		{"LICENSE-APACHE-2.0.txt", true, "", true},
		{"LICENSE.apache2", true, "", true},
		{"LICENSE-2.0.txt", true, "", true},
		{"LICENSE.2.0", true, "", true},
		{"LICENSE-v2", true, "", true},
		{"COPYING.LESSER", true, "", true},
		{"COPYING.LIB", true, "", true},
		{"LICENSE-SQLITE_VEC", true, "SQLITE_VEC", true},
		{"LICENSE.SQLITE_VEC", true, "SQLITE_VEC", true},
		{"LICENSE-GO", true, "GO", true},
		{"LICENSE-MMAP-GO", true, "MMAP-GO", true},
		{"LICENSE-LOGO", true, "", false},
		{"LICENSE.docs", true, "", false},
		{"LICENSE-3RD-PARTY.md", true, "", false},
		{"LICENSE-THIRD-PARTY", true, "", false},
		{"LICENSE-THIRD-PARTY-NOTICES.txt", true, "", false},
		{"LICENSE-3RD-PARTY-LICENSES.md", true, "", false},
		{"LICENSE.third_party_licenses", true, "", false},
		{"LICENSE-ThirdPartyNotices.txt", true, "", false},
		{"LICENSE-third-party-license", true, "", false},
		{"LICENSE-THIRD-PARTY-SOFTWARE-NOTICES.txt", true, "", false},
		{"LICENSE-THIRD-PARTIES", true, "", false},
		{"LICENSE-THIRD-PARTY-DEPENDENCIES.md", true, "", false},
		{"LICENSE-THIRD-PARTY-SQLITE", true, "THIRD-PARTY-SQLITE", true},
		{"LICENSE-PARTY-NOTICES", true, "PARTY-NOTICES", true},
		{"vendor/modernc.org/memory/LICENSE-GO", true, "GO", true},
		{"lib/a.jar!META-INF/LICENSE-GO", true, "GO", true},
		{"license-checker.js", false, "", false},
		{"LICENSES", false, "", false},
		{"LICENSE-", false, "", false},
		{"LICENSE.", false, "", false},
		{"NOTICE", false, "", false},
		{"README.md", false, "", false},
	}
	for _, tc := range cases {
		ok, scope, code := NoticeName(tc.name)
		if ok != tc.ok || scope != tc.scope || code != tc.code {
			t.Errorf("NoticeName(%q) = (%v, %q, %v), want (%v, %q, %v)", tc.name, ok, scope, code, tc.ok, tc.scope, tc.code)
		}
	}
}

func TestRecordScopesSuffixedNotice(t *testing.T) {
	g := Grant{SPDXID: "MIT", StartLine: 3, EndLine: 21, Confidence: 100}
	for _, rel := range []string{"vendor/m/LICENSE-SQLITE_VEC", "vendor/m/LICENSE.SQLITE_VEC"} {
		var c sbom.Component
		g.Record(&c, rel)
		if len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Scope != "SQLITE_VEC" || c.LicenseEvidence[0].StartLine != 3 || c.LicenseEvidence[0].EndLine != 21 {
			t.Fatalf("%s evidence %+v", rel, c.LicenseEvidence)
		}
		if len(c.Licenses) != 1 || c.Licenses[0].SPDXID != "MIT" || c.LicenseConfidence != "review" {
			t.Fatalf("%s grant %+v", rel, c)
		}
	}

	stated := Grant{SPDXID: "MIT", Scope: "src/vec", Confidence: 100}
	var c sbom.Component
	stated.Record(&c, "LICENSE-SQLITE_VEC")
	if c.LicenseEvidence[0].Scope != "src/vec" {
		t.Fatalf("a scope stated in the text must win over the file name: %+v", c.LicenseEvidence)
	}

	for _, rel := range []string{"LICENSE-LOGO", "LICENSE.docs", "LICENSE-3RD-PARTY.md"} {
		var c sbom.Component
		g.Record(&c, rel)
		if len(c.LicenseEvidence) != 1 || len(c.Licenses) != 0 || c.LicenseSource != "" {
			t.Fatalf("%s licensed code %+v", rel, c)
		}
	}
}
