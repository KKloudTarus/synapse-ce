package ownsbom

import (
	"maps"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// lockPins collects what each lockfile records for one package version. The walk only adds to it, and apply
// sorts once at the end, so the cost does not grow with the square of the number of lockfiles.
type lockPins struct {
	paths []string
	// checksums is keyed by upper-case algorithm. A zero value marks an algorithm that two lockfiles disagree
	// about. It stays for the rest of the walk, so a later lockfile cannot settle the conflict.
	checksums map[string]sbom.Checksum
}

func (p *lockPins) add(c sbom.Component) {
	if c.Location != "" {
		p.paths = append(p.paths, c.Location)
	}
	for _, sum := range c.Checksums {
		algorithm := strings.ToUpper(sum.Algorithm)
		if held, ok := p.checksums[algorithm]; ok && held.Value != sum.Value {
			sum = sbom.Checksum{}
		}
		p.checksums[algorithm] = sum
	}
}

// apply lists every lockfile on c, sorted, and keeps the checksums that no two lockfiles disagree about. A
// pnpm workspace member has one manifest however many lockfiles cover it, so its Locations stay as parsed.
func (p *lockPins) apply(c *sbom.Component) {
	slices.Sort(p.paths)
	if paths := slices.Compact(p.paths); len(paths) > 1 {
		c.Locations = paths
	}
	c.Checksums = nil
	for _, algorithm := range slices.Sorted(maps.Keys(p.checksums)) {
		if sum := p.checksums[algorithm]; sum.Value != "" {
			c.Checksums = append(c.Checksums, sum)
		}
	}
}
