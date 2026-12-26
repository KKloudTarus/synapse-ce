package advisory

import (
	"strings"
)

// PEP 440 local versions ("1.0+ubuntu.1", "2.1.0+cu118") label private builds of a public release. PEP 440
// gives them a total order, but that order says nothing about which build carries a fix: "+cpu" sorts
// below "+cu118" by spelling alone. Synapse therefore uses a narrower, documented contract when an OSV
// range bound is compared with an installed PyPI version (see docs/guide/vulnerability-intelligence.md):
//
//  1. Different public versions: the public versions decide; local segments are irrelevant.
//  2. A bound with NO local segment: the candidate's local segment is ignored, so every local build of
//     the release relates to the bound exactly as the public release does. This is the PEP 440 rule for
//     matching a public identifier, and it is what packaging's specifiers do for <, <=, >, >= and ==.
//  3. A bound WITH a local segment and the same public version:
//     a. an identical local segment (after normalization) is equal;
//     b. the same build lineage is ordered by PEP 440: both locals have the same number of segments, every
//        alphanumeric segment is equal, and only numeric segments differ ("+ubuntu.1" < "+ubuntu.2");
//     c. anything else is unresolved: a candidate with no local segment, a different build tag
//        ("+cpu" against "+cu118"), or a different segment shape. The matcher then reports the range as not
//        evaluable and never lets that bound clear the candidate.
//
// Local segments are split on ".", "-" and "_" and compared case-insensitively, per PEP 440 normalization.

// splitLocal normalizes a local segment ("Ubuntu-1_2") to lower-cased parts (["ubuntu", "1", "2"]).
func splitLocal(local string) []string {
	return strings.FieldsFunc(strings.ToLower(local), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
}

func isNumericSegment(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// compareLocalSegments is the PEP 440 local-version order: segment by segment, two numeric segments compare
// as integers, two alphanumeric segments compare lexically, a numeric segment sorts above an alphanumeric
// one, and when one list is a prefix of the other the longer list is greater. An absent local segment
// (nil) sorts below any present one.
func compareLocalSegments(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return -1
	case len(b) == 0:
		return 1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		an, bn := isNumericSegment(a[i]), isNumericSegment(b[i])
		var d int
		switch {
		case an && bn:
			d = compareNumeric(a[i], b[i])
		case an:
			d = 1
		case bn:
			d = -1
		default:
			d = strings.Compare(a[i], b[i])
		}
		if d != 0 {
			return d
		}
	}
	return cmpInt(len(a), len(b))
}

// sameLocalLineage reports whether two local segment lists describe builds of one lineage: equal length,
// equal alphanumeric segments, and numeric segments in the same positions. Only such pairs are ordered.
func sameLocalLineage(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		an, bn := isNumericSegment(a[i]), isNumericSegment(b[i])
		if an != bn {
			return false
		}
		if !an && a[i] != b[i] {
			return false
		}
	}
	return true
}

// comparePEP440Total is the full PEP 440 order, local segments included. The matcher sorts range bounds
// with it so bounds that share a public version still sort deterministically; it is never used to decide
// whether a candidate is affected.
func comparePEP440Total(a, b string) int {
	pa, oka := parsePEP440(a)
	pb, okb := parsePEP440(b)
	if !oka || !okb {
		return strings.Compare(a, b)
	}
	if d := comparePublic(pa, pb); d != 0 {
		return d
	}
	return compareLocalSegments(pa.local, pb.local)
}

// pep440BoundRelation relates an installed version to one range bound under the contract above. cmp is
// -1/0/+1 (version below / at / above the bound); resolved is false when the contract does not support the
// relation, in which case cmp is the PEP 440 order and only informational.
func pep440BoundRelation(version, bound string) (cmp int, resolved bool) {
	pv, okv := parsePEP440(version)
	pb, okb := parsePEP440(bound)
	if !okv || !okb {
		return strings.Compare(version, bound), false
	}
	if d := comparePublic(pv, pb); d != 0 {
		return d, true
	}
	if len(pb.local) == 0 {
		return 0, true
	}
	// An absent candidate local fails sameLocalLineage on length, so it is unresolved too.
	return compareLocalSegments(pv.local, pb.local), sameLocalLineage(pv.local, pb.local)
}

// FixListed reports whether an explicit versions list names a fix candidate as affected. For PyPI an entry
// that names a local build ("1.0+abc.2") does not list a different build of the same lineage ("1.0+abc.10").
// listed without supported means the only entries that may name the candidate are builds the contract cannot
// order against it. An entry without a local segment still lists every build of its release. Matching an
// installed version uses AffectedVersionList, which keeps the public-version rule.
func FixListed(ecosystem, candidate string, versions []string) (listed, supported bool) {
	if ecosystem != "PyPI" {
		listed = AffectedVersionList(ecosystem, candidate, versions)
		return listed, listed
	}
	for _, entry := range versions {
		if !AffectedVersionList(ecosystem, candidate, []string{entry}) {
			continue
		}
		comparison, comparable, ordered := FixRelation(ecosystem, candidate, entry)
		if !comparable || (ordered && comparison == 0) {
			return true, true
		}
		if !ordered {
			listed = true
		}
	}
	return listed, false
}
