package projectanalysis

import "testing"

func TestSourceManifestStored(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest SourceManifest
		want     bool
	}{
		{"empty", SourceManifest{}, false},
		{"digest only", SourceManifest{Digest: "sha256:x"}, true},
		{"files", SourceManifest{Files: []SourceFile{{Path: "a.go"}}}, true},
		{"truncated without files", SourceManifest{Truncated: true}, true},
	} {
		if got := tc.manifest.Stored(); got != tc.want {
			t.Fatalf("%s: Stored() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
