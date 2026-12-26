package ownadvisory

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// A merged advisory whose Go and GitHub ranges disagree about the installed version still produces the
// finding, with its severity unchanged, and the description names both ranges.
func TestScanNotesConflictingRangesForTheInstalledVersion(t *testing.T) {
	cryptoRange := func(introduced string) advisory.AffectedPackage {
		return advisory.AffectedPackage{
			Ecosystem: "Go", Package: "golang.org/x/crypto", FixedVersion: "0.52.0",
			Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: introduced}, {Fixed: "0.52.0"}}}},
		}
	}
	merged := advisory.Advisory{
		ID: "CVE-2026-46595", Aliases: []string{"GO-2026-5023", "GHSA-x527-x647-q7gg"}, Summary: "ssh flaw", CVSSScore: 9.8,
		Affected: []advisory.AffectedPackage{cryptoRange("0.43.0"), cryptoRange("0")},
	}
	store := memStore{byKey: map[string][]advisory.Advisory{"Go|golang.org/x/crypto": {merged}}}
	cases := []struct {
		version string
		note    bool
	}{
		{"v0.36.0", true},
		{"v0.43.0", false},
	}
	for _, tc := range cases {
		doc := &sbom.SBOM{Components: []sbom.Component{{
			Name: "golang.org/x/crypto", Version: tc.version, PURL: "pkg:golang/golang.org/x/crypto@" + tc.version,
		}}}
		raws, err := New(store).Scan(context.Background(), doc)
		if err != nil {
			t.Fatalf("%s: scan: %v", tc.version, err)
		}
		if len(raws) != 1 {
			t.Fatalf("%s: want 1 finding, got %d", tc.version, len(raws))
		}
		got := raws[0]
		if got.Severity != shared.SeverityCritical || got.FixedVersion != "0.52.0" {
			t.Fatalf("%s: severity=%s fixed=%q", tc.version, got.Severity, got.FixedVersion)
		}
		hasNote := strings.Contains(got.Description, "disagree at "+tc.version)
		if hasNote != tc.note {
			t.Fatalf("%s: description=%q", tc.version, got.Description)
		}
		if tc.note && (!strings.HasPrefix(got.Description, "ssh flaw ") ||
			!strings.Contains(got.Description, "included by >= 0, < 0.52.0, excluded by >= 0.43.0, < 0.52.0")) {
			t.Fatalf("%s: description=%q", tc.version, got.Description)
		}
		if !tc.note && got.Description != "ssh flaw" {
			t.Fatalf("%s: description changed without a disagreement: %q", tc.version, got.Description)
		}
	}
}

// A catalog advisory merged from a Go record and a GitHub record names both in the finding.
func TestScanNamesTheRecordsBehindConflictingRanges(t *testing.T) {
	observation := func(record, introduced string) advisory.Observation {
		return advisory.Observation{SourceType: "osv", SourceID: "osv", RecordID: record, Status: advisory.StatusActive,
			Advisory: advisory.Advisory{ID: record, Aliases: []string{"CVE-2026-46595"}, Affected: []advisory.AffectedPackage{{
				Ecosystem: "Go", Package: "golang.org/x/crypto", FixedVersion: "0.52.0",
				Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: introduced}, {Fixed: "0.52.0"}}}},
			}}}}
	}
	merged, err := advisory.Merge([]advisory.Observation{observation("GO-2026-5023", "0.43.0"), observation("GHSA-x527-x647-q7gg", "0")})
	if err != nil {
		t.Fatal(err)
	}
	store := memStore{byKey: map[string][]advisory.Advisory{"Go|golang.org/x/crypto": {merged.Project()}}}
	raws, err := New(store).Scan(context.Background(), &sbom.SBOM{Components: []sbom.Component{{
		Name: "golang.org/x/crypto", Version: "v0.36.0", PURL: "pkg:golang/golang.org/x/crypto@v0.36.0",
	}}})
	if err != nil || len(raws) != 1 {
		t.Fatalf("findings = %+v, err = %v, want one", raws, err)
	}
	want := "included by >= 0, < 0.52.0 (GHSA-x527-x647-q7gg), excluded by >= 0.43.0, < 0.52.0 (GO-2026-5023)"
	if !strings.Contains(raws[0].Description, want) {
		t.Fatalf("description = %q, want it to contain %q", raws[0].Description, want)
	}
}
