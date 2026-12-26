package advisory

import (
	"sort"
	"strings"
)

// RangeDisagreement describes affected blocks of one advisory that give different answers for the same
// installed version. Merge keeps every distinct affected block from every source record, and MatchDetails
// reports a match when any block includes the version. When a Go vulnerability database record and a
// broader GitHub record cover the same package with ranges that share a bound but differ in extent, the
// installed version can sit inside one range and outside the other. The finding is kept; this value lets a
// reviewer see which ranges include the version and which exclude it.
type RangeDisagreement struct {
	Ecosystem string
	Package   string
	Version   string
	// Including and Excluding hold the rendered ranges, sorted, each followed by the ids of the records that
	// published it when they are known: ">= 0.43.0, < 0.52.0 (GO-2026-5023)".
	Including []string
	Excluding []string
}

// RangeDisagreement reports whether comparable affected ranges for (ecosystem, name) disagree about version.
//
// Two blocks are comparable when both carry ranges the owned comparator can evaluate for version and the
// ranges share a lower bound or an upper bound of the same kind. Sharing a bound is what separates two
// records describing the same vulnerable interval from the ordinary case of one advisory listing disjoint
// intervals, such as [1.0, 1.5) and [2.0, 2.3), where a version in the first and outside the second is not
// a conflict. Adjacent intervals such as [1.0, 1.5) and [1.5, 2.0) share a value only across kinds (the
// first's fixed is the second's introduced), so they are not comparable either.
//
// A block with no ranges, a block that lists only explicit versions, and a block whose ranges cannot be
// evaluated for this version are left out. A missing record or missing range data says nothing about
// whether the version is unaffected, so it never counts as an excluding answer.
//
// Only Go modules are compared; every other ecosystem reports no disagreement.
func (a Advisory) RangeDisagreement(ecosystem, name, version, architecture string) (RangeDisagreement, bool) {
	if ecosystem != "Go" {
		return RangeDisagreement{}, false
	}
	type block struct {
		ranges   []Range
		records  []string
		includes bool
	}
	var including, excluding []block
	for _, aff := range a.Affected {
		if aff.Ecosystem != ecosystem || aff.Package != name || !ArchitectureApplies(aff.Architectures, architecture) {
			continue
		}
		if len(aff.Ranges) == 0 || len(aff.Versions) > 0 || !RangesEvaluable(ecosystem, version, aff.Ranges) {
			continue
		}
		current := block{ranges: aff.Ranges, records: aff.Records, includes: affectedRanges(ecosystem, version, aff.Ranges)}
		if current.includes {
			including = append(including, current)
		} else {
			excluding = append(excluding, current)
		}
	}
	if len(including) == 0 || len(excluding) == 0 {
		return RangeDisagreement{}, false
	}
	in := map[string][]string{}
	out := map[string][]string{}
	for _, inc := range including {
		for _, exc := range excluding {
			if !rangesShareBound(inc.ranges, exc.ranges) {
				continue
			}
			for _, r := range inc.ranges {
				in[renderRange(r)] = append(in[renderRange(r)], inc.records...)
			}
			for _, r := range exc.ranges {
				out[renderRange(r)] = append(out[renderRange(r)], exc.records...)
			}
		}
	}
	if len(in) == 0 {
		return RangeDisagreement{}, false
	}
	return RangeDisagreement{
		Ecosystem: ecosystem,
		Package:   name,
		Version:   version,
		Including: rangesWithRecords(in),
		Excluding: rangesWithRecords(out),
	}, true
}

// Sentence renders the disagreement as one plain sentence for a finding description.
func (d RangeDisagreement) Sentence() string {
	return "Affected ranges for " + d.Package + " disagree at " + d.Version + ": included by " +
		strings.Join(d.Including, "; ") + ", excluded by " + strings.Join(d.Excluding, "; ") +
		". Review which source record applies."
}

func rangesShareBound(left, right []Range) bool {
	lower, upper := rangeBounds(left)
	otherLower, otherUpper := rangeBounds(right)
	for value := range lower {
		if _, ok := otherLower[value]; ok {
			return true
		}
	}
	for value := range upper {
		if _, ok := otherUpper[value]; ok {
			return true
		}
	}
	return false
}

// rangeBounds splits a block's events into lower bounds (introduced) and upper bounds (fixed, last affected
// or limit, each tagged with its kind so a fixed bound never equals a last-affected bound of the same value).
func rangeBounds(ranges []Range) (lower, upper map[string]struct{}) {
	lower, upper = map[string]struct{}{}, map[string]struct{}{}
	for _, r := range ranges {
		for _, e := range r.Events {
			switch {
			case strings.TrimSpace(e.Introduced) != "":
				lower[normalizeIntroduced(e.Introduced)] = struct{}{}
			case strings.TrimSpace(e.Fixed) != "":
				upper["fixed:"+strings.TrimSpace(e.Fixed)] = struct{}{}
			case strings.TrimSpace(e.LastAffected) != "":
				upper["last_affected:"+strings.TrimSpace(e.LastAffected)] = struct{}{}
			case strings.TrimSpace(e.Limit) != "":
				upper["limit:"+strings.TrimSpace(e.Limit)] = struct{}{}
			}
		}
	}
	return lower, upper
}

// normalizeIntroduced folds only the open start. An explicit 0.0.0 is an ordinary release that a
// pseudo-version of zero sorts below, so it stays a distinct bound.
func normalizeIntroduced(value string) string {
	if isOpenIntroduced(value) {
		return openIntroduced
	}
	return strings.TrimSpace(value)
}

// renderRange renders one range's events in order, for example ">= 0.43.0, < 0.52.0". An introduced "0"
// renders as ">= 0" so a reviewer sees the range is open from the start.
func renderRange(r Range) string {
	parts := make([]string, 0, len(r.Events))
	for _, e := range r.Events {
		switch {
		case strings.TrimSpace(e.Introduced) != "":
			parts = append(parts, ">= "+normalizeIntroduced(e.Introduced))
		case strings.TrimSpace(e.Fixed) != "":
			parts = append(parts, "< "+strings.TrimSpace(e.Fixed))
		case strings.TrimSpace(e.LastAffected) != "":
			parts = append(parts, "<= "+strings.TrimSpace(e.LastAffected))
		case strings.TrimSpace(e.Limit) != "":
			parts = append(parts, "< "+strings.TrimSpace(e.Limit)+" (limit)")
		}
	}
	return strings.Join(parts, ", ")
}

func rangesWithRecords(recordsByRange map[string][]string) []string {
	out := make([]string, 0, len(recordsByRange))
	for rendered, records := range recordsByRange {
		if records = uniqueSorted(records); len(records) > 0 {
			rendered += " (" + strings.Join(records, ", ") + ")"
		}
		out = append(out, rendered)
	}
	sort.Strings(out)
	return out
}
