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
func (p *lockPins) apply(c *sbom.Component) {
	slices.Sort(p.paths)
	if paths := slices.Compact(p.paths); len(paths) > 1 {
		c.Locations = paths
	}
	c.Checksums = p.checksums.Agreed()
}

// LockChecksums collects the digests that the lockfiles of one package version record, keyed by upper-case
// algorithm. A Python lockfile lists one digest per artifact file, and two lockfiles can list different files of
// one release, so it holds the sorted digests that every lockfile with that algorithm records. An empty list
// marks an algorithm on which the lockfiles share none. It stays for the rest of the walk, so a later lockfile
// cannot settle the conflict. The registry merges the copies of a version with it, and the manifest enricher
// fills another producer's components with it, so neither takes a digest from whichever lockfile it read first.
type LockChecksums map[string][]string

// Add records the checksums that one lockfile lists for the version.
func (l LockChecksums) Add(sums []sbom.Checksum) {
	recorded := map[string][]string{}
	for _, sum := range sums {
		algorithm := strings.ToUpper(sum.Algorithm)
		recorded[algorithm] = append(recorded[algorithm], sum.Value)
	}
	for algorithm, values := range recorded {
		if held, ok := l[algorithm]; ok {
			values = slices.DeleteFunc(values, func(value string) bool {
				_, shared := slices.BinarySearch(held, value)
				return !shared
			})
		}
		slices.Sort(values)
		l[algorithm] = values
	}
}

// OneChecksumPerAlgorithm reduces the digests that a single lockfile records for a version by the rule of
// LockChecksums. A parser returns every digest, so an inventory built from its result needs this.
func OneChecksumPerAlgorithm(sums []sbom.Checksum) []sbom.Checksum {
	if len(sums) < 2 {
		return sums
	}
	l := LockChecksums{}
	l.Add(sums)
	return l.Agreed()
}

// Agreed returns the smallest shared digest of each algorithm, sorted by algorithm, or nil. One digest is
// enough for integrity, and the smallest does not depend on the order of the lockfiles or of their lists.
func (l LockChecksums) Agreed() []sbom.Checksum {
	var out []sbom.Checksum
	for _, algorithm := range slices.Sorted(maps.Keys(l)) {
		if values := l[algorithm]; len(values) > 0 {
			out = append(out, sbom.Checksum{Algorithm: algorithm, Value: values[0]})
		}
	}
	return out
}

// ChecksumConflicts remembers when slots in one lockfile disagree. Parsers
// omit those checksums from their components, but the walk must distinguish
// that omission from a missing digest when another file declares one.
type ChecksumConflicts map[string]map[string]bool

func (c ChecksumConflicts) record(purl, algorithm string) {
	if c != nil {
		if c[purl] == nil {
			c[purl] = make(map[string]bool)
		}
		c[purl][strings.ToUpper(algorithm)] = true
	}
}

// Filter keeps the algorithms that no lockfile disputed for this PURL.
func (c ChecksumConflicts) Filter(purl string, sums []sbom.Checksum) []sbom.Checksum {
	if len(sums) == 0 || len(c[purl]) == 0 {
		return sums
	}
	var out []sbom.Checksum
	for _, sum := range sums {
		if !c[purl][strings.ToUpper(sum.Algorithm)] {
			out = append(out, sum)
		}
	}
	return out
}
