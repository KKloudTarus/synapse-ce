package sca

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// TestCDXLicensesExportUnresolvedValuesByName checks that only a license policy resolved to an SPDX
// identifier is exported as a CycloneDX license id. A proprietary statement or an unrecognised value keeps
// its text as a name, so it is never presented as a known license.
func TestCDXLicensesExportUnresolvedValuesByName(t *testing.T) {
	for _, tc := range []struct {
		name string
		lic  sbom.License
		want []cdxOutLicense
	}{
		{name: "resolved identifier", lic: sbom.License{SPDXID: "MIT", Name: "MIT", Category: sbom.LicensePermissive},
			want: []cdxOutLicense{{License: &cdxOutLicenseID{ID: "MIT"}}}},
		{name: "proprietary", lic: sbom.License{SPDXID: "proprietary", Name: "proprietary", Category: sbom.LicenseProprietary},
			want: []cdxOutLicense{{License: &cdxOutLicenseID{Name: "proprietary"}}}},
		{name: "license ref", lic: sbom.License{SPDXID: "LicenseRef-Oracle-FUTC", Name: "LicenseRef-Oracle-FUTC", Category: sbom.LicenseProprietary},
			want: []cdxOutLicense{{License: &cdxOutLicenseID{Name: "LicenseRef-Oracle-FUTC"}}}},
		{name: "unrecognised value", lic: sbom.License{SPDXID: "Custom-1", Name: "Custom-1", Category: sbom.LicenseUnknown},
			want: []cdxOutLicense{{License: &cdxOutLicenseID{Name: "Custom-1"}}}},
		{name: "uncategorised identifier keeps the id", lic: sbom.License{SPDXID: "Apache-2.0", Name: "Apache-2.0"},
			want: []cdxOutLicense{{License: &cdxOutLicenseID{ID: "Apache-2.0"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := cdxLicenses(sbom.Component{Licenses: []sbom.License{tc.lic}})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("cdxLicenses = %+v, want %+v", got, tc.want)
			}
		})
	}
}
