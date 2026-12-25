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
	scanned := img.OS + "/" + img.Architecture
	if img.Variant != "" {
		scanned += "/" + img.Variant
	}
	return fmt.Sprintf("image index %s lists other runnable platform(s) that were NOT scanned: %s; only %s was analyzed",
		img.IndexDigest, strings.Join(img.UnscannedPlatforms, ", "), scanned)
}

// ImageIndexPlatformWarning reports an image whose config names another platform than the index it was pulled
// from. It returns "" when they agree. Both names come from the registry, so they are quoted.
func ImageIndexPlatformWarning(img *sbom.ImageInfo) string {
	if img == nil || img.IndexPlatform == "" {
		return ""
	}
	return fmt.Sprintf("the image index lists %s as %q, but the image itself says %q; it was scanned, and the results name the platform of the image itself",
		img.Digest, img.IndexPlatform, img.PlatformString())
}
