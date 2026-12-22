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
	paths     []string
	checksums LockChecksums
}

func (p *lockPins) add(c sbom.Component) {
	if c.Location != "" {
		p.paths = append(p.paths, c.Location)
	}
	p.checksums.Add(c.Checksums)
}

// apply lists every lockfile on c, sorted, and keeps the checksums that no two lockfiles disagree about. A
// pnpm workspace member has one manifest however many lockfiles cover it, so its Locations stay as parsed.
// It returns the algorithms that two lockfiles record different digests for.
func (p *lockPins) apply(c *sbom.Component) (disputed []string) {
	slices.Sort(p.paths)
	if paths := slices.Compact(p.paths); len(paths) > 1 {
		c.Locations = paths
	}
	c.Checksums = p.checksums.Agreed()
	return p.checksums.disputed()
}

// LockChecksums collects the checksums that the lockfiles of one package version record, keyed by upper-case
// algorithm. A zero value marks an algorithm that two lockfiles disagree about. It stays for the rest of the
// walk, so a later lockfile cannot settle the conflict. The registry merges the copies of a version with it,
// and the manifest enricher fills another producer's components with it, so neither takes a digest from
// whichever lockfile it read first.
type LockChecksums map[string]sbom.Checksum

// Add records the checksums that one lockfile lists for the version.
func (l LockChecksums) Add(sums []sbom.Checksum) {
	for _, sum := range sums {
		algorithm := strings.ToUpper(sum.Algorithm)
		if held, ok := l[algorithm]; ok && held.Value != sum.Value {
			sum = sbom.Checksum{}
		}
		l[algorithm] = sum
	}
}

// Agreed returns the checksums that no two lockfiles disagree about, sorted by algorithm, or nil.
func (l LockChecksums) Agreed() []sbom.Checksum {
	var out []sbom.Checksum
	for _, algorithm := range slices.Sorted(maps.Keys(l)) {
		if sum := l[algorithm]; sum.Value != "" {
			out = append(out, sum)
		}
	}
	return out
}

// disputed returns the algorithms that two lockfiles record different digests for, sorted.
func (l LockChecksums) disputed() []string {
	var out []string
	for _, algorithm := range slices.Sorted(maps.Keys(l)) {
		if l[algorithm] == (sbom.Checksum{}) {
			out = append(out, algorithm)
		}
	}
	return out
}
