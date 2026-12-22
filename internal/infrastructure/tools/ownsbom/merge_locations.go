package ownsbom

import (
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// mergeLocations lists every manifest that names one package version, sorted and without duplicates, so the
// owners of each lockfile see the component whichever directory the walk reached first.
func mergeLocations(dst, src sbom.Component) []string {
	paths := make([]string, 0, len(dst.Locations)+len(src.Locations)+2)
	paths = append(paths, dst.Locations...)
	paths = append(paths, dst.Location)
	paths = append(paths, src.Locations...)
	paths = append(paths, src.Location)
	paths = slices.DeleteFunc(paths, func(p string) bool { return p == "" })
	slices.Sort(paths)
	return slices.Compact(paths)
}

// mergeChecksums joins the digests two lockfiles record for one package version. A digest only one of them
// records is kept, so the result does not depend on which lockfile was read first. When both record the
// same algorithm with different values the locks disagree about the artifact, and neither value is kept.
func mergeChecksums(dst, src []sbom.Checksum) []sbom.Checksum {
	if len(src) == 0 {
		return dst
	}
	if len(dst) == 0 {
		return slices.Clone(src)
	}
	byAlgorithm := make(map[string][]string, len(dst)+len(src))
	for _, set := range [][]sbom.Checksum{dst, src} {
		for _, c := range set {
			key := strings.ToUpper(c.Algorithm)
			if !slices.Contains(byAlgorithm[key], c.Value) {
				byAlgorithm[key] = append(byAlgorithm[key], c.Value)
			}
		}
	}
	out := make([]sbom.Checksum, 0, len(byAlgorithm))
	for _, set := range [][]sbom.Checksum{dst, src} {
		for _, c := range set {
			key := strings.ToUpper(c.Algorithm)
			values, ok := byAlgorithm[key]
			if !ok {
				continue // already emitted, or dropped as conflicting
			}
			if len(values) == 1 {
				out = append(out, c)
			}
			delete(byAlgorithm, key)
		}
	}
	slices.SortStableFunc(out, func(a, b sbom.Checksum) int { return strings.Compare(a.Algorithm, b.Algorithm) })
	if len(out) == 0 {
		return nil
	}
	return out
}
