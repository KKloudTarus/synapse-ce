package ownsbom

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// componentSet accumulates a parser's components, de-duplicating by PURL identity – the same identity the
// registry's cross-parser second pass keys on (sbom.ComponentID, which is the PURL when one is set). It is
// pure DATA (no I/O): each parser builds the Component with its OWN ecosystem encoding (npm %40, PyPI
// PEP-503, …) and the shared Location/Scope, then hands it to add; the set owns the dedup invariant so it
// can't drift between parsers. A component missing a name, version, or PURL is dropped – an SBOM entry must
// be identifiable and matchable against an advisory.
type componentSet struct {
	seen     map[string]int // PURL -> position in comps
	comps    []sbom.Component
	evidence sbom.LicenseEvidenceIndex
}

// newComponentSet returns an empty set.
func newComponentSet() *componentSet {
	return &componentSet{seen: map[string]int{}, evidence: sbom.LicenseEvidenceIndex{}}
}

// add records a component unless it is incomplete (no name/version/PURL). A PURL-duplicate of one held is not
// added, but its scope is merged into the held one with sbom.MergeScope: one manifest can name a package twice
// (npm installs one version at several paths, and iterates them in map order; a pom.xml can declare a
// coordinate twice), and which entry came first must not decide whether the package ships.
func (s *componentSet) add(c sbom.Component) {
	if c.Name == "" || c.Version == "" || c.PURL == "" {
		return
	}
	if i, dup := s.seen[c.PURL]; dup {
		s.evidence.Merge(i, &s.comps[i], c)
		s.comps[i].Scope = sbom.MergeScope(s.comps[i].Scope, c.Scope)
		return
	}
	s.seen[c.PURL] = len(s.comps)
	s.comps = append(s.comps, c)
}

// components returns the accumulated, de-duplicated components.
func (s *componentSet) components() []sbom.Component { return s.comps }

// declaredSHA256 returns the SHA-256 that a lockfile declares for a package archive, as lowercase hex. Only 64
// hexadecimal characters count, the form pub and Hex write: a missing, short, long or non-hex value gives no
// checksum. It is what the lockfile declares and is not checked against the archive.
func declaredSHA256(value string) []sbom.Checksum {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size {
		return nil
	}
	return []sbom.Checksum{{Algorithm: "SHA256", Value: hex.EncodeToString(raw)}}
}

// rangesFor builds the per-target requested-range map for one dependency edge from the edge's targets
// and the parent's target->declared-range index (D3.8), so an edge carries only the ranges for its own
// targets. It returns nil when no target has a recorded range, keeping the field omitempty-absent for a
// format that does not expose declared ranges.
func rangesFor(targets []string, byTarget map[string]string) map[string]string {
	var out map[string]string
	for _, t := range targets {
		if r, ok := byTarget[t]; ok && r != "" {
			if out == nil {
				out = make(map[string]string, len(targets))
			}
			out[t] = r
		}
	}
	return out
}

// stripInlineComment truncates a line at the first '#' that is not inside a double-quoted string, removing a
// trailing TOML/YAML/Elixir line comment. Without this, a comment's tokens (a dependency-shaped tuple, a
// quoted name in a `deps` array, a version range) would be parsed as data and fabricate an edge — a
// violation of the no-fabricated-data bar. It understands only double-quoted strings (the quoting these
// hand-scanned formats use for the values in question); a '#' inside such a string is preserved.
func stripInlineComment(line string) string {
	inStr := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inStr = !inStr
		case '#':
			if !inStr {
				return line[:i]
			}
		}
	}
	return line
}
