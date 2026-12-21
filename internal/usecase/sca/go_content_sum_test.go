package sca

import (
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestCycloneDXGoContentChecksumIsAPropertyNotAHash(t *testing.T) {
	const h1 = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	for _, tc := range []struct {
		name string
		mod  *sbom.GoModule
		want []cdxOutProperty
	}{
		{"recorded checksum", &sbom.GoModule{Selected: true, ContentH1: h1}, []cdxOutProperty{
			{Name: "synapse:go:module-content-h1", Value: h1},
			{Name: "synapse:go:module-content-h1:source", Value: "go.sum (recorded, not verified)"},
		}},
		{"unknown checksum stays absent", &sbom.GoModule{Selected: true}, nil},
		{"non-Go component", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sbom.Component{Name: "m", Version: "v1.0.0", PURL: "pkg:golang/m@v1.0.0", GoModule: tc.mod}
			if got := cdxProperties(c); !slices.Equal(got, tc.want) {
				t.Fatalf("properties = %+v, want %+v", got, tc.want)
			}
			if len(c.Checksums) != 0 {
				t.Fatal("a module content checksum must never become an artifact digest")
			}
		})
	}
}
