package ownadvisory

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// gemPlatformAdvisories are the report's three synthetic RubyGems advisories for nokogiri: one fixed in
// 1.16.5, one introduced in 1.16.5, and one that lists 1.16.4 by name.
func gemPlatformAdvisories() []advisory.Advisory {
	affected := func(ranges []advisory.Range, versions []string, fixed string) []advisory.AffectedPackage {
		return []advisory.AffectedPackage{{Ecosystem: "RubyGems", Package: "nokogiri", Ranges: ranges, Versions: versions, FixedVersion: fixed}}
	}
	return []advisory.Advisory{
		{ID: "GHSA-gem-fixed", Summary: "fixed in 1.16.5", CVSSScore: 7.5, Affected: affected(
			[]advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.16.5"}}}}, nil, "1.16.5")},
		{ID: "GHSA-gem-intro", Summary: "introduced in 1.16.5", CVSSScore: 7.5, Affected: affected(
			[]advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "1.16.5"}}}}, nil, "")},
		{ID: "GHSA-gem-listed", Summary: "lists 1.16.4", CVSSScore: 7.5, Affected: affected(nil, []string{"1.16.4"}, "")},
	}
}

// TestGemPlatformBuildsGetThePlainVersionAdvisories scans each Gemfile.lock platform build the way the
// owned SBOM producer inventories it (pkg:gem/<name>@<version>-<platform>), and requires every build to get
// the same advisories and the same fix as its plain version. The build stays its own component.
func TestGemPlatformBuildsGetThePlainVersionAdvisories(t *testing.T) {
	store := memStore{byKey: map[string][]advisory.Advisory{"RubyGems|nokogiri": gemPlatformAdvisories()}}
	platforms := []string{"", "x86_64-linux", "aarch64-linux", "x86_64-linux-musl", "arm64-darwin", "x86_64-darwin", "x64-mingw-ucrt", "x64-mingw32", "java"}
	want := map[string]struct {
		ids   string
		fixed string
	}{
		"1.16.5": {ids: "GHSA-gem-intro", fixed: ""},
		"1.16.4": {ids: "GHSA-gem-fixed,GHSA-gem-listed", fixed: "1.16.5"},
	}
	for base, expected := range want {
		for _, platform := range platforms {
			version := base
			if platform != "" {
				version += "-" + platform
			}
			doc := &sbom.SBOM{Components: []sbom.Component{{Name: "nokogiri", Version: version, PURL: "pkg:gem/nokogiri@" + version}}}
			raws, err := New(store).Scan(context.Background(), doc)
			if err != nil {
				t.Fatalf("scan %s: %v", version, err)
			}
			var ids []string
			for _, r := range raws {
				ids = append(ids, r.AdvisoryID)
				if r.Version != version {
					t.Errorf("%s: finding version = %q, want the build's own version", version, r.Version)
				}
				if r.AdvisoryID == "GHSA-gem-fixed" && r.FixedVersion != expected.fixed {
					t.Errorf("%s: fixed version = %q, want %q", version, r.FixedVersion, expected.fixed)
				}
			}
			sort.Strings(ids)
			if got := strings.Join(ids, ","); got != expected.ids {
				t.Errorf("nokogiri %s: advisories %q, want %q (the plain %s)", version, got, expected.ids, base)
			}
		}
	}
}

// An advisory that lists only the Java build leaves the Linux build alone but keeps the plain version, whose
// platform is unknown. A release whose
// Java build is listed is not suggested as the fix for a Java build or for an unknown one.
func TestGemAdvisoryForOnePlatform(t *testing.T) {
	store := memStore{byKey: map[string][]advisory.Advisory{"RubyGems|nokogiri": {{
		ID: "GHSA-gem-java", Summary: "Java builds only", CVSSScore: 7.5,
		Affected: []advisory.AffectedPackage{{Ecosystem: "RubyGems", Package: "nokogiri", Versions: []string{"1.16.4-java", "1.16.5-java"}, FixedVersion: "1.16.5"}},
	}}}}
	for version, want := range map[string]int{"1.16.4-java": 1, "1.16.4": 1, "1.16.4-x86_64-linux": 0} {
		doc := &sbom.SBOM{Components: []sbom.Component{{Name: "nokogiri", Version: version, PURL: "pkg:gem/nokogiri@" + version}}}
		raws, err := New(store).Scan(context.Background(), doc)
		if err != nil {
			t.Fatalf("scan %s: %v", version, err)
		}
		if len(raws) != want {
			t.Errorf("nokogiri %s: %d findings, want %d: %+v", version, len(raws), want, raws)
		}
		for _, r := range raws {
			if r.FixedVersion != "" {
				t.Errorf("nokogiri %s: suggests %q, whose Java build is listed as affected", version, r.FixedVersion)
			}
		}
	}
}
