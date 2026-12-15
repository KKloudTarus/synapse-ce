package advisory

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// TestMergeKeepsLimitEvents checks that an OSV "limit" event survives Merge and still caps the range.
// normalizeAffected used to keep only introduced/fixed/last_affected events, so a range capped by a limit
// lost its cap during Merge and matched every version at or beyond it.
func TestMergeKeepsLimitEvents(t *testing.T) {
	observation := func(record string, ranges []Range) Observation {
		return Observation{
			SourceType: "osv", SourceID: "osv-main", RecordID: record, Status: StatusActive,
			ModifiedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Advisory: Advisory{
				ID:       "GHSA-LIMI-TLIM-ITLI",
				Affected: []AffectedPackage{{Ecosystem: "npm", Package: "capped", Ranges: ranges}},
			},
		}
	}
	capped := []Range{{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}, {Limit: " 2.0.0 "}}}}

	for _, tc := range []struct {
		name    string
		ranges  []Range
		version string
		want    bool
	}{
		{"below the introduced bound", capped, "0.9.0", false},
		{"inside the capped range", capped, "1.5.0", true},
		{"exactly at the limit", capped, "2.0.0", false},
		{"beyond the limit", capped, "3.1.0", false},
		{"open range without a limit still matches", []Range{{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}}}}, "3.1.0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			canonical, err := Merge([]Observation{observation("GHSA-LIMI-TLIM-ITLI", tc.ranges)})
			if err != nil {
				t.Fatal(err)
			}
			if len(canonical.Advisory.Affected) != 1 {
				t.Fatalf("affected=%+v", canonical.Advisory.Affected)
			}
			ranges := canonical.Advisory.Affected[0].Ranges
			if got := Affected("npm", tc.version, ranges, nil); got != tc.want {
				t.Fatalf("Affected(%s) after Merge=%v, want %v (ranges %+v)", tc.version, got, tc.want, ranges)
			}
		})
	}

	t.Run("limit is trimmed and kept in the merged range", func(t *testing.T) {
		canonical, err := Merge([]Observation{observation("GHSA-LIMI-TLIM-ITLI", capped)})
		if err != nil {
			t.Fatal(err)
		}
		want := []Range{{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}, {Limit: "2.0.0"}}}}
		if got := canonical.Advisory.Affected[0].Ranges; !reflect.DeepEqual(got, want) {
			t.Fatalf("ranges=%+v, want %+v", got, want)
		}
	})

	t.Run("identical capped ranges from two sources collapse to one", func(t *testing.T) {
		second := observation("CVE-2026-55555", []Range{{Type: "semver", Events: []Event{{Introduced: "1.0.0"}, {Limit: "2.0.0"}}}})
		second.SourceID, second.SourceType = "ghsa-main", "ghsa"
		second.Advisory.Aliases = []string{"GHSA-LIMI-TLIM-ITLI"}
		second.Advisory.ID = "CVE-2026-55555"
		canonical, err := Merge([]Observation{observation("GHSA-LIMI-TLIM-ITLI", capped), second})
		if err != nil {
			t.Fatal(err)
		}
		if got := canonical.Advisory.Affected[0].Ranges; len(got) != 1 {
			t.Fatalf("ranges=%+v, want one deduplicated capped range", got)
		}
	})

	t.Run("a capped and an uncapped range stay distinct", func(t *testing.T) {
		both := []Range{
			{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}, {Limit: "2.0.0"}}},
			{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}}},
		}
		canonical, err := Merge([]Observation{observation("GHSA-LIMI-TLIM-ITLI", both)})
		if err != nil {
			t.Fatal(err)
		}
		if got := canonical.Advisory.Affected[0].Ranges; len(got) != 2 {
			t.Fatalf("ranges=%+v, want both ranges kept", got)
		}
	})

	t.Run("limit round-trips through the stored JSON form", func(t *testing.T) {
		canonical, err := Merge([]Observation{observation("GHSA-LIMI-TLIM-ITLI", capped)})
		if err != nil {
			t.Fatal(err)
		}
		blob, err := json.Marshal(canonical.Advisory)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Advisory
		if err := json.Unmarshal(blob, &decoded); err != nil {
			t.Fatal(err)
		}
		if Affected("npm", "3.1.0", decoded.Affected[0].Ranges, nil) {
			t.Fatalf("decoded range lost its cap: %s", blob)
		}
	})
}
