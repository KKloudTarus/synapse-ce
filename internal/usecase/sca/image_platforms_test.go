package sca

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestUnscannedPlatformsWarning(t *testing.T) {
	tests := []struct {
		name string
		img  *sbom.ImageInfo
		want []string // substrings; nil means no warning
	}{
		{name: "no image", img: nil},
		{name: "single-platform manifest", img: &sbom.ImageInfo{OS: "linux", Architecture: "amd64"}},
		{name: "platforms without an index digest", img: &sbom.ImageInfo{OS: "linux", Architecture: "amd64", UnscannedPlatforms: []string{"linux/arm64"}}},
		{name: "index scanned with nothing left over", img: &sbom.ImageInfo{OS: "linux", Architecture: "amd64", IndexDigest: "sha256:idx"}},
		{
			name: "index with other platforms",
			img:  &sbom.ImageInfo{OS: "linux", Architecture: "amd64", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64", "linux/arm/v7"}},
			want: []string{"sha256:idx", "linux/arm64, linux/arm/v7", "only linux/amd64 was analyzed"},
		},
		{
			name: "scanned platform carries its variant",
			img:  &sbom.ImageInfo{OS: "linux", Architecture: "arm", Variant: "v7", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/amd64"}},
			want: []string{"only linux/arm/v7 was analyzed"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := unscannedPlatformsWarning(tt.img)
			if tt.want == nil {
				if got != "" {
					t.Fatalf("warning = %q, want none", got)
				}
				return
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Fatalf("warning %q does not contain %q", got, w)
				}
			}
		})
	}
}

// A scan of one platform of a multi-platform index must say which platforms it left out, in the
// result a CI job and the assessment lane both read.
func TestScanReportsUnscannedImagePlatforms(t *testing.T) {
	img := &sbom.ImageInfo{Reference: "registry.example/app:1", OS: "linux", Architecture: "amd64", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64"}}
	svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir(), image: img}, &fakeAudit{}, &fakeDetector{})
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range result.SourceWarnings {
		if strings.Contains(w, "linux/arm64") && strings.Contains(w, "NOT scanned") {
			found = true
		}
	}
	if !found {
		t.Fatalf("source warnings %q do not name the unscanned linux/arm64 platform", result.SourceWarnings)
	}
}

// An image whose config contradicts its index is scanned: the result names both platforms and the required
// engines stay complete, so the exit code does not depend on the mismatch.
func TestScanReportsMislabeledImagePlatform(t *testing.T) {
	scan := func(indexPlatform string) *ScanResult {
		img := &sbom.ImageInfo{Reference: "registry.example/app:1", Digest: "sha256:m", OS: "linux", Architecture: "amd64", IndexDigest: "sha256:idx", IndexPlatform: indexPlatform}
		svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir(), image: img}, &fakeAudit{}, &fakeDetector{})
		result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	same, differs := scan(""), scan("linux/arm64")
	if len(differs.SourceWarnings) != len(same.SourceWarnings)+1 || !slices.ContainsFunc(differs.SourceWarnings, func(w string) bool {
		return strings.Contains(w, `sha256:m as "linux/arm64"`) && strings.Contains(w, `says "linux/amd64"`)
	}) {
		t.Errorf("source warnings = %q, want one more than %q that names both platforms", differs.SourceWarnings, same.SourceWarnings)
	}
	if differs.EngineCoverage.Complete() != same.EngineCoverage.Complete() || differs.Image.IndexPlatform != "linux/arm64" {
		t.Errorf("coverage %+v, want %+v; index platform %q", differs.EngineCoverage, same.EngineCoverage, differs.Image.IndexPlatform)
	}
}
