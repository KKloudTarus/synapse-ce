package sca

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// unscannedPlatformsWarning reports the runnable platforms of a multi-platform image index that the
// scan did not pull. It returns "" for a single-platform image or an index scanned in full.
func unscannedPlatformsWarning(img *sbom.ImageInfo) string {
	if img == nil || img.IndexDigest == "" || len(img.UnscannedPlatforms) == 0 {
		return ""
	}
	w := fmt.Sprintf("image index %s lists other runnable platform(s) that were NOT scanned: %s",
		img.IndexDigest, strings.Join(img.UnscannedPlatforms, ", "))
	if scanned := imageConfigPlatform(img); scanned != "" {
		// Escape registry data while keeping ordinary platform names unquoted.
		quoted := fmt.Sprintf("%.64q", scanned)
		w += "; only " + quoted[1:len(quoted)-1] + " was analyzed"
	}
	return w
}

// ImageIndexPlatformWarning reports an image whose config names another platform than the index it was pulled
// from. It returns "" when they agree. Both names come from the registry, so they are quoted.
func ImageIndexPlatformWarning(img *sbom.ImageInfo) string {
	if img == nil || img.IndexPlatform == "" {
		return ""
	}
	return fmt.Sprintf("the image index lists %s as %q, but the image itself says %q; it was scanned, and the results name the platform of the image itself",
		img.Digest, img.IndexPlatform, imageConfigPlatform(img))
}

func imageConfigPlatform(img *sbom.ImageInfo) string {
	if p := img.PlatformString(); p != "" {
		return p
	}
	var parts []string
	if v := strings.TrimSpace(img.OS); v != "" {
		parts = append(parts, "os="+v)
	}
	if v := strings.TrimSpace(img.Architecture); v != "" {
		parts = append(parts, "architecture="+v)
	}
	if v := strings.TrimSpace(img.Variant); v != "" {
		parts = append(parts, "variant="+v)
	}
	return strings.Join(parts, ", ")
}
