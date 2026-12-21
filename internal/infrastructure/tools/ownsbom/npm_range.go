package ownsbom

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

// npmComparator is one bound of a desugared npm range: an operator and a canonical "vX.Y.Z[-pre]" version.
type npmComparator struct {
	op, version string
}

// npmRangeSatisfied reports whether version satisfies an npm range: comparator sets joined by "||", each a
// hyphen range or a space-separated list of primitive, x, tilde and caret comparators. As npm does, a
// prerelease version satisfies a set only when one of its comparators names a prerelease of the same
// major.minor.patch. A version or range it cannot read satisfies nothing.
func npmRangeSatisfied(version, rng string) bool {
	v, ok := parseNPMPartial(strings.TrimSpace(version))
	if !ok || v.parts != 3 {
		return false
	}
	sets, ok := npmRangeSets(rng)
	if !ok {
		return false
	}
	current := v.canonical()
	for _, comparators := range sets {
		if npmSetSatisfied(current, v, comparators) {
			return true
		}
	}
	return false
}

// npmRangeAny reports whether a readable range accepts any version: "", "*", "x", or an alternative without
// a bound.
func npmRangeAny(rng string) bool {
	sets, ok := npmRangeSets(rng)
	if !ok {
		return false
	}
	for _, comparators := range sets {
		if len(comparators) == 0 {
			return true
		}
	}
	return false
}

// npmRangeSets desugars every "||" alternative. As in npm, one unreadable alternative makes the whole range
// unreadable.
func npmRangeSets(rng string) ([][]npmComparator, bool) {
	var sets [][]npmComparator
	for _, set := range strings.Split(rng, "||") {
		comparators, ok := npmComparatorSet(set)
		if !ok {
			return nil, false
		}
		sets = append(sets, comparators)
	}
	return sets, true
}

func npmSetSatisfied(current string, v npmPartial, comparators []npmComparator) bool {
	prereleaseAllowed := v.pre == ""
	for _, c := range comparators {
		d := semver.Compare(current, c.version)
		switch {
		case c.op == "=" && d != 0, c.op == ">" && d <= 0, c.op == ">=" && d < 0, c.op == "<" && d >= 0, c.op == "<=" && d > 0:
			return false
		}
		if semver.Prerelease(c.version) != "" && strings.TrimSuffix(c.version, semver.Prerelease(c.version)) == strings.TrimSuffix(current, v.pre) {
			prereleaseAllowed = true
		}
	}
	return prereleaseAllowed
}

// npmComparatorSet desugars one "||" alternative into plain comparators. An empty result matches every
// release.
func npmComparatorSet(set string) ([]npmComparator, bool) {
	fields := strings.Fields(set)
	if len(fields) == 3 && fields[1] == "-" {
		low, okLow := parseNPMPartial(fields[0])
		high, okHigh := parseNPMPartial(fields[2])
		if !okLow || !okHigh {
			return nil, false
		}
		var out []npmComparator
		if low.parts > 0 {
			out = append(out, npmComparator{">=", low.canonical()})
		}
		return append(out, high.upper("<=")...), true
	}
	var out []npmComparator
	for i := 0; i < len(fields); i++ {
		token := fields[i]
		if strings.Trim(token, "<>=~^") == "" && i+1 < len(fields) { // "> 1.2" spells ">1.2"
			i++
			token += fields[i]
		}
		op := ""
		for _, candidate := range []string{">=", "<=", "~>", ">", "<", "=", "~", "^"} {
			if strings.HasPrefix(token, candidate) {
				op = candidate
				break
			}
		}
		p, ok := parseNPMPartial(token[len(op):])
		// npm lets "=" prefix only a partial or a tilde or caret operand, so ==1.2.3 is unreadable but ==1.2 is not.
		if !ok || p.parts == 3 && strings.HasPrefix(token[len(op):], "=") && op != "~" && op != "~>" && op != "^" {
			return nil, false
		}
		out = append(out, p.comparators(op)...)
	}
	return out, true
}

// npmPartial is a version with possibly missing or wildcard trailing parts: parts counts the numbers given.
type npmPartial struct {
	nums  [3]int
	parts int
	pre   string // "-..." when all three numbers are given
}

func parseNPMPartial(s string) (npmPartial, bool) {
	var p npmPartial
	s = strings.TrimPrefix(strings.TrimPrefix(s, "="), "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	elems := strings.Split(core, ".")
	if core == "" || len(elems) > 3 {
		return p, false
	}
	wildcard := false
	for _, e := range elems {
		if e == "x" || e == "X" || e == "*" {
			wildcard = true
			continue
		}
		n, err := strconv.Atoi(e)
		if err != nil || n < 0 || e[0] == '+' || (len(e) > 1 && e[0] == '0') {
			return p, false
		}
		if wildcard { // npm reads 1.x.3 as 1.x
			continue
		}
		p.nums[p.parts] = n
		p.parts++
	}
	if hasPre {
		if p.parts != 3 {
			return p, false
		}
		p.pre = "-" + pre
	}
	return p, semver.IsValid(p.canonical())
}

// canonical fills the missing parts with zeros.
func (p npmPartial) canonical() string {
	return fmt.Sprintf("v%d.%d.%d%s", p.nums[0], p.nums[1], p.nums[2], p.pre)
}

// next returns the lowest prerelease of the version that increments part at and zeroes the parts after it.
func (p npmPartial) next(at int) string {
	n := [3]int{}
	copy(n[:at], p.nums[:at])
	n[at] = p.nums[at] + 1
	return fmt.Sprintf("v%d.%d.%d-0", n[0], n[1], n[2])
}

// upper returns the bound that ends a hyphen range or a <= comparator.
func (p npmPartial) upper(op string) []npmComparator {
	switch p.parts {
	case 0:
		return nil
	case 3:
		return []npmComparator{{op, p.canonical()}}
	default:
		return []npmComparator{{"<", p.next(p.parts - 1)}}
	}
}

// comparators desugars one comparator, following node-semver's rules for partial versions.
func (p npmPartial) comparators(op string) []npmComparator {
	none := []npmComparator{{"<", "v0.0.0-0"}}
	switch op {
	case "", "=":
		if p.parts == 3 {
			return []npmComparator{{"=", p.canonical()}}
		}
		if p.parts == 0 {
			return nil
		}
		return []npmComparator{{">=", p.canonical()}, {"<", p.next(p.parts - 1)}}
	case "~", "~>":
		if p.parts == 0 {
			return nil
		}
		return []npmComparator{{">=", p.canonical()}, {"<", p.next(min(p.parts, 2) - 1)}}
	case "^":
		if p.parts == 0 {
			return nil
		}
		at := 0
		for at < p.parts-1 && p.nums[at] == 0 {
			at++
		}
		return []npmComparator{{">=", p.canonical()}, {"<", p.next(at)}}
	case ">":
		if p.parts == 0 {
			return none
		}
		if p.parts == 3 {
			return []npmComparator{{">", p.canonical()}}
		}
		return []npmComparator{{">=", strings.TrimSuffix(p.next(p.parts-1), "-0")}}
	case ">=":
		if p.parts == 0 {
			return nil
		}
		return []npmComparator{{">=", p.canonical()}}
	case "<":
		if p.parts == 0 {
			return none
		}
		if p.parts == 3 {
			return []npmComparator{{"<", p.canonical()}}
		}
		return []npmComparator{{"<", p.canonical() + "-0"}}
	default: // "<="
		return p.upper("<=")
	}
}
