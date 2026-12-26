package sca

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestPartialImageConfigWarningMakesAssessmentPartial(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	item := engagementWithScope(t, "myrepo")
	for label, want := range map[string]scanrun.TerminalStatus{"": scanrun.StatusSucceeded, "linux/arm64": scanrun.StatusPartial} {
		img := &sbom.ImageInfo{Reference: "registry.example/app", Digest: "sha256:" + strings.Repeat("a", 64), Architecture: "amd64", IndexPlatform: label}
		result := &ScanResult{Image: img, ReproDigest: strings.Repeat("b", 64), Completeness: ports.Completeness{Confident: true},
			Manifest: ports.ScanManifest{ToolVersions: map[string]string{"scanner": "1"}}}
		if warning := ImageIndexPlatformWarning(img); warning != "" {
			result.SourceWarnings = []string{warning}
		}
		request := ports.AcquireRequest{Kind: ports.TargetImage, Value: img.Reference}
		_, status, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, result, "")
		if err != nil || status != want {
			t.Errorf("index platform %q: status %s (err %v), want %s", label, status, err, want)
		}
	}
}

func TestImageIndexPlatformWarningPartialConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		img  *sbom.ImageInfo
		want string
	}{
		"full platform": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", OS: "linux", Architecture: "amd64", IndexPlatform: "linux/arm64"},
			want: `says "linux/amd64"`,
		},
		"architecture only": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", Architecture: "amd64", IndexPlatform: "linux/arm64"},
			want: `says "architecture=amd64"`,
		},
		"os only": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", OS: "windows", IndexPlatform: "linux/arm64"},
			want: `says "os=windows"`,
		},
		"variant only": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", Variant: "v6", IndexPlatform: "linux/arm/v7"},
			want: `says "variant=v6"`,
		},
		"os and variant": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", OS: "linux", Variant: "v6", IndexPlatform: "linux/arm/v7"},
			want: `says "os=linux, variant=v6"`,
		},
		"architecture and variant": {
			img:  &sbom.ImageInfo{Digest: "sha256:m", Architecture: "arm", Variant: "v6", IndexPlatform: "linux/arm/v7"},
			want: `says "architecture=arm, variant=v6"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := ImageIndexPlatformWarning(tc.img)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("warning = %q, want substring %q", got, tc.want)
			}
		})
	}
}

func TestUnscannedPlatformsWarningPartialConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		img  *sbom.ImageInfo
		want []string
	}{
		"architecture only": {
			img:  &sbom.ImageInfo{Architecture: "amd64", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64"}},
			want: []string{"sha256:idx", "linux/arm64", "only architecture=amd64 was analyzed"},
		},
		"os only": {
			img:  &sbom.ImageInfo{OS: "windows", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64"}},
			want: []string{"only os=windows was analyzed"},
		},
		"variant only": {
			img:  &sbom.ImageInfo{Variant: "v6", IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64"}},
			want: []string{"only variant=v6 was analyzed"},
		},
		"no stated platform": {
			img:  &sbom.ImageInfo{IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/arm64"}},
			want: []string{"sha256:idx lists other runnable platform(s) that were NOT scanned: linux/arm64"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := unscannedPlatformsWarning(tc.img)
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Fatalf("warning = %q, want substring %q", got, want)
				}
			}
			if name == "no stated platform" && strings.Contains(got, "; only") {
				t.Fatalf("warning = %q, must not say only when no platform is stated", got)
			}
		})
	}
}

func TestUnscannedPlatformsWarningEscapesConfig(t *testing.T) {
	for _, osName := range []string{"", "linux"} {
		img := &sbom.ImageInfo{OS: osName, Architecture: "arm\n\x1b[31m" + strings.Repeat("x", 1000),
			IndexDigest: "sha256:idx", UnscannedPlatforms: []string{"linux/amd64"}}
		got := unscannedPlatformsWarning(img)
		if strings.ContainsAny(got, "\n\x1b") || !strings.Contains(got, "arm\\n\\x1b") || strings.Contains(got, strings.Repeat("x", 65)) {
			t.Fatalf("unsafe platform warning: %.150q", got)
		}
	}
}
