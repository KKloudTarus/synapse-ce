package advisory

import (
	"sort"
	"strings"
)

// Range is one OSV `affected[].ranges[]` entry: a type + ordered boundary events. SEMVER ranges match by
// strict SemVer; ECOSYSTEM ranges match by the ecosystem's own ordering (SemVer for Go/npm/crates.io, PEP
// 440 for PyPI); GIT ranges (and ecosystems without an owned comparator) are skipped – see schemeFor.
type Range struct {
	Type   string  // "SEMVER" | "ECOSYSTEM" | "GIT"
	Events []Event // introduced / fixed / last_affected boundaries
}

// openIntroduced is the OSV "introduced" value that opens a range at the start of the version line. It is
// an unbounded lower bound and never the literal release 0: it sorts before every finite version, including
// a pre-release or Go pseudo-version of 0.0.0 ("0.0.0-20210101000000-abcdef123456"), a PEP 440 dev release
// ("0.0.dev1") and a distro tilde version ("0~beta-1"). An explicit zero release ("0.0.0", "0.0") stays an
// ordinary version, so a pre-release of it remains outside the range.
const openIntroduced = "0"

// isOpenIntroduced reports whether an "introduced" value is the open start rather than a version.
func isOpenIntroduced(v string) bool { return strings.TrimSpace(v) == openIntroduced }

// Event is one OSV range boundary – exactly one field is set. "introduced":"0" is the open start of the
// version line (see openIntroduced), not the release 0.0.0.
type Event struct {
	Introduced   string
	Fixed        string
	LastAffected string
	// Limit is the OSV "limit" event: an EXCLUSIVE upper bound that caps the range (a version at or beyond it
	// is outside this range), used mainly by GIT ranges but valid in SEMVER/ECOSYSTEM ranges too. It bounds
	// affectedness like Fixed, but it is a range cap, not a remediation, so it never feeds a fixed-version.
	Limit string
}

// Affected is the matcher entry point: a version is affected by an advisory if it is in the advisory's
// explicit affected-versions list OR falls in one of its version ranges (OSV treats these as alternatives).
// Ranges are matched with the ECOSYSTEM's ordering (SemVer for Go/npm/crates.io, PEP 440 for PyPI, …); a
// range type/ecosystem with no sound owned comparator – including every GIT range – is skipped, so the
// explicit versions list is the only signal there (a guessed order would risk a false match). This is what
// the owned DetectionSource calls; it queries the owned store, no third-party service.
// ArchitectureApplies reports whether an affected block constrained to architectures applies to a
// component whose architecture is componentArch.
//
// It fails closed in both unprovable directions. An empty constraint set means the source carried no
// architecture evidence, so the block applies everywhere and every architecture-blind source keeps its
// existing behavior. A non-empty constraint set is authoritative evidence that the block applies only to
// those architectures, so an empty componentArch does NOT match: we cannot prove the installed package is
// inside the vendor's set, and guessing would reintroduce the over-match this constraint exists to prevent.
//
// "noarch" is compared literally rather than treated as a wildcard. A vendor block scoped to noarch
// describes architecture-independent content, and the installed component that carries it is itself tagged
// noarch, so a literal comparison is both correct and the conservative reading.
// unsatisfiableArchitecture marks an affected block whose architecture constraint was present in the source
// but carried no usable token. It is deliberately not a real architecture name and contains a character that
// cannot appear in one, so ArchitectureApplies never satisfies it and the block matches nothing. Normalization
// substitutes it rather than emptying the list, because an empty list means "no constraint, applies to every
// architecture" and would turn malformed vendor evidence into a wider match.
const unsatisfiableArchitecture = "\x00unsatisfiable"

func ArchitectureApplies(architectures []string, componentArch string) bool {
	if len(architectures) == 0 {
		return true
	}
	component := strings.ToLower(strings.TrimSpace(componentArch))
	if component == "" {
		return false
	}
	for _, architecture := range architectures {
		if strings.ToLower(strings.TrimSpace(architecture)) == component {
			return true
		}
	}
	return false
}

func Affected(ecosystem, version string, ranges []Range, versions []string) bool {
	return AffectedVersionList(ecosystem, version, versions) || affectedRanges(ecosystem, version, ranges)
}

// RangesEvaluable reports whether every range has a sound comparator for the
// ecosystem and the supplied version is valid for that comparator. Explicit
// versions remain independently matchable when ranges are not evaluable.
//
// A range is also not evaluable when the version relates to one of its bounds in a way the scheme does not
// support, such as a PyPI local build compared with a bound that names a different local build
// (pep440_local.go). The match still runs, conservatively, but the caller records the input as unresolved.
func RangesEvaluable(ecosystem, version string, ranges []Range) bool {
	for _, current := range ranges {
		sc, ok := schemeFor(ecosystem, current.Type)
		if !ok || !sc.valid(version) {
			return false
		}
		if sc.relate == nil {
			continue
		}
		for _, e := range current.Events {
			bound := eventBound(e)
			if bound == "" || !sc.valid(bound) {
				continue
			}
			if _, resolved := sc.relate(version, bound); !resolved {
				return false
			}
		}
	}
	return true
}

// RangeReadable reports whether the range says where it starts and its scheme can read every bound it names. The match
// skips a bound it cannot read, so a version outside a range that is not readable may still be affected.
func RangeReadable(ecosystem string, r Range) bool {
	sc, ok := schemeFor(ecosystem, r.Type)
	if !ok {
		return false
	}
	starts := false
	for _, e := range r.Events {
		if !isOpenIntroduced(e.Introduced) && !sc.valid(eventBound(e)) {
			return false
		}
		starts = starts || e.Introduced != ""
	}
	return starts
}

// BoundRelationUnresolved reports whether the version meets a range bound whose relation its scheme cannot
// decide, such as a PyPI build compared with a bound that names a different local build (pep440_local.go).
// Unlike RangesEvaluable it ignores ranges with no scheme or an unparseable version: it answers only "did
// the match rest on an undecidable order", so a finding can say so.
func BoundRelationUnresolved(ecosystem, version string, ranges []Range) bool {
	for _, current := range ranges {
		sc, ok := schemeFor(ecosystem, current.Type)
		if !ok || sc.relate == nil || !sc.valid(version) {
			continue
		}
		for _, e := range current.Events {
			bound := eventBound(e)
			if bound == "" || !sc.valid(bound) {
				continue
			}
			if _, resolved := sc.relate(version, bound); !resolved {
				return true
			}
		}
	}
	return false
}

// RangesInclude reports whether any range includes version. supported is true when at least one including
// range has only bounds the contract can order against the version; included without supported means every
// including range rests on an undecidable order. Each range is judged on its own, so the answer does not
// depend on how a record groups its ranges into affected blocks.
func RangesInclude(ecosystem, version string, ranges []Range) (included, supported bool) {
	for _, current := range ranges {
		single := []Range{current}
		if !affectedRanges(ecosystem, version, single) {
			continue
		}
		if !BoundRelationUnresolved(ecosystem, version, single) {
			return true, true
		}
		included = true
	}
	return included, false
}

// FixRelation relates an installed version to a candidate fixed version with the same contract the matcher
// uses for range bounds, so a fix and the range it closes are ordered alike. comparable is false when the
// ecosystem has no owned ordering or either version is unparseable. resolved is false when both parse but
// the contract cannot order them, for example a PyPI build "1.0+abd" against the fix "1.0+abc.10"; cmp is
// then only informational. For every ecosystem without a bound contract the result equals CompareVersions.
func FixRelation(ecosystem, installed, candidate string) (cmp int, comparable, resolved bool) {
	sc, ok := schemeFor(ecosystem, "ECOSYSTEM")
	if !ok || !sc.valid(installed) || !sc.valid(candidate) {
		return 0, false, false
	}
	cmp, resolved = sc.relation(installed, candidate)
	return cmp, true, resolved
}

// eventBound returns the version an event names, or "" for none, including the open start.
func eventBound(e Event) string {
	switch {
	case isOpenIntroduced(e.Introduced):
		return ""
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return e.Limit
}

// AffectedVersionList reports whether version is in an OSV `affected[].versions` explicit enumeration –
// the most authoritative signal an advisory carries, complementing the range match. It first tries an
// exact token match (a leading 'v' normalized on both sides so "1.2.3" matches "v1.2.3"), then, when the
// ecosystem has an owned comparator, ecosystem-CANONICAL equality, so a PyPI advisory listing "1.0"
// matches a "1.0.0" component (PEP 440 trailing zeros), Maven folds qualifiers, and so on. An empty or
// comparator-less ecosystem falls back to the exact token match only (fail-closed, no guessed order).
// A RubyGems entry that names a platform does not match another platform's build (rubygems_platform.go).
func AffectedVersionList(ecosystem, version string, versions []string) bool {
	if version == "" {
		return false
	}
	v := normalizeVersionToken(version)
	for _, x := range versions {
		// Fast path: an exact match after trimming a leading v. Then ecosystem-canonical equality via the
		// per-ecosystem comparator, so a PyPI advisory listing "1.0" matches component "1.0.0" (PEP 440
		// trailing zeros), Maven folds qualifiers, etc. — instead of only the raw string form.
		if normalizeVersionToken(x) == v {
			return true
		}
		if ecosystem == "RubyGems" && !gemEntryCovers(normalizeVersionToken(x), v) {
			continue
		}
		if cmp, ok := CompareVersions(ecosystem, version, x); ok && cmp == 0 {
			return true
		}
	}
	return false
}

func normalizeVersionToken(s string) string {
	return strings.TrimPrefix(strings.TrimSpace(s), "v")
}

// AffectedSemver reports whether version falls in any SEMVER-type range (ecosystem-agnostic strict SemVer):
// >= an "introduced" bound and strictly < the next "fixed" (or <= a "last_affected"), per the OSV schema. It
// is the ecosystem-less helper – ECOSYSTEM/GIT ranges need an ecosystem to choose an ordering and are skipped
// here. An empty/unparseable version is never affected (fail-closed).
func AffectedSemver(version string, ranges []Range) bool {
	return affectedRanges("", version, ranges)
}

// scheme is the version ordering for one (ecosystem, range-type): how to compare two version strings, and
// which strings it can soundly parse (the fail-closed gate). A range whose (ecosystem, type) has no scheme is
// skipped – the matcher never guesses an order it can't justify.
type scheme struct {
	compare func(a, b string) int
	valid   func(string) bool
	// order, when set, sorts range bounds; it must be a total order that refines compare. Nil means compare.
	order func(a, b string) int
	// relate, when set, relates an installed version to one range bound and reports whether the relation is
	// supported. Nil means compare, always supported.
	relate func(version, bound string) (int, bool)
}

func (sc scheme) sortOrder(a, b string) int {
	if sc.order != nil {
		return sc.order(a, b)
	}
	return sc.compare(a, b)
}

func (sc scheme) relation(version, bound string) (int, bool) {
	if sc.relate != nil {
		return sc.relate(version, bound)
	}
	return sc.compare(version, bound), true
}

var (
	semverScheme = scheme{compare: CompareSemver, valid: validCore}
	pep440Scheme = scheme{compare: comparePEP440, valid: validPEP440, order: comparePEP440Total, relate: pep440BoundRelation}
)

// schemeFor picks the ordering for a range. A SEMVER-type range is strict SemVer for ANY ecosystem (that is
// what the OSV type asserts). An ECOSYSTEM-type range uses the ecosystem's own ordering: SemVer for the
// SemVer-versioned ecosystems, PEP 440 for PyPI, and the owned Maven / RubyGems / NuGet comparators
// (versions_eco.go). GIT ranges, unknown types, and any ecosystem still without an owned comparator return
// ok=false → the range is skipped (the explicit versions list is then the only signal), so a version is
// never silently mis-ordered into a false match.
func schemeFor(ecosystem, rangeType string) (scheme, bool) {
	switch rangeType {
	case "SEMVER":
		return semverScheme, true
	case "ECOSYSTEM":
		switch ecosystem {
		case "Go", "npm", "crates.io":
			return semverScheme, true
		case "PyPI":
			return pep440Scheme, true
		case "Maven":
			return mavenScheme, true
		case "RubyGems":
			return rubygemsScheme, true
		case "NuGet":
			return nugetScheme, true
		case "Hex", "Pub", "GitHub Actions":
			// Hex (Elixir) and Pub (Dart) are strict SemVer 2.0; their OSV range boundaries are plain
			// versions, so the shared SemVer engine orders them, and validCore fail-closes on a non-SemVer
			// boundary (a git ref, a `dev-*` branch) rather than guessing (EPIC #1034, #1037). GitHub Actions
			// ranges are release tags in the same shape; a commit SHA or a floating major tag fails closed (#1665).
			return semverScheme, true
		case "Packagist":
			return packagistScheme, true
		}
		// OS-package families (Debian/Ubuntu/Alpine/RPM distros) use the distro's native ordering;
		// their OSV ecosystem names are release-versioned ("Debian:10", "Alpine:v3.18", …).
		if s, ok := osFamilyScheme(ecosystem); ok {
			return s, true
		}
	}
	return scheme{}, false
}

// CompareVersions orders two versions under the ecosystem's version scheme. The bool is false (and the
// int meaningless) when the ecosystem is unknown or either version is unparseable, so callers fail closed
// rather than trusting a lexical comparison.
func CompareVersions(ecosystem, left, right string) (int, bool) {
	sc, ok := schemeFor(ecosystem, "ECOSYSTEM")
	if !ok || !sc.valid(left) || !sc.valid(right) {
		return 0, false
	}
	return sc.compare(left, right), true
}

// OrderVersions is the total order CompareVersions refines: versions it calls equal but that differ in a PyPI
// local segment are ordered by PEP 440, so "1.0+abc.9" sorts before "1.0+abc.10". Use it to sort versions,
// never to decide whether one version is affected or fixed.
func OrderVersions(ecosystem, left, right string) (int, bool) {
	sc, ok := schemeFor(ecosystem, "ECOSYSTEM")
	if !ok || !sc.valid(left) || !sc.valid(right) {
		return 0, false
	}
	return sc.sortOrder(left, right), true
}

// affectedRanges reports whether version falls in any of the advisory's ranges, each matched with its
// (ecosystem, type) scheme. A range with no scheme (GIT, or an unsupported ecosystem ordering) is skipped; a
// version the scheme can't parse fails closed (skipped) rather than matching.
func affectedRanges(ecosystem, version string, ranges []Range) bool {
	for _, r := range ranges {
		sc, ok := schemeFor(ecosystem, r.Type)
		if !ok || !sc.valid(version) {
			continue
		}
		if affectedInRange(version, r.Events, sc) {
			return true
		}
	}
	return false
}

// affectedInRange walks one range's events in version order. OSV semantics: events partition the version
// line into alternating not-affected / affected intervals; "introduced" opens an affected interval, "fixed"
// closes it (exclusive), "last_affected" closes it (inclusive). A version is affected iff the most recent
// boundary at or before it is an "introduced", or an earlier interval ended at a close the scheme could not
// place against the version while that interval held it. The verdict for one range with several
// non-overlapping intervals therefore matches the same intervals given as separate ranges. Overlapping
// intervals, and bounds at one version listed out of timeline order, keep the plain event-walk result.
func affectedInRange(version string, events []Event, sc scheme) bool {
	type bound struct {
		v    string
		kind int  // 0 introduced, 1 fixed (exclusive), 2 last_affected (inclusive)
		open bool // the open start: below every finite version, so it has no version to compare
	}
	var bounds []bound
	for _, e := range events {
		switch {
		case e.Introduced != "":
			if isOpenIntroduced(e.Introduced) {
				// The OSV open start. Rewriting it to the literal 0.0.0 placed it above every pre-release and
				// pseudo-version of zero: a Go range [0, 0.0.0-<pseudo>) then sorted its fixed bound first and
				// re-opened at 0.0.0, flagging every later release and missing the vulnerable pseudo-versions.
				bounds = append(bounds, bound{kind: 0, open: true})
			} else if sc.valid(e.Introduced) { // skip a malformed advisory bound rather than corrupt the walk (#3/#4)
				bounds = append(bounds, bound{v: e.Introduced, kind: 0})
			}
		case e.Fixed != "":
			if sc.valid(e.Fixed) {
				bounds = append(bounds, bound{v: e.Fixed, kind: 1})
			}
		case e.LastAffected != "":
			if sc.valid(e.LastAffected) {
				bounds = append(bounds, bound{v: e.LastAffected, kind: 2})
			}
		case e.Limit != "":
			// A "limit" caps the range: a version at or beyond it is outside this range, exactly like an
			// exclusive "fixed" bound for the purpose of deciding affectedness.
			if sc.valid(e.Limit) {
				bounds = append(bounds, bound{v: e.Limit, kind: 1})
			}
		}
	}
	if len(bounds) == 0 {
		return false
	}
	// Sort by VERSION only, STABLY – so events sharing a version keep their input (timeline) order. This
	// replays the OSV event timeline faithfully (#1): a `fixed` then a re-`introduced` at the same version
	// re-opens the interval; an `introduced` then a `fixed` at the same version is a zero-width exclusion.
	// (A kind-based tie-break would conflate those two and silently mark a re-opened range clean.)
	// The open start precedes every finite bound; several open starts keep their timeline order.
	sort.SliceStable(bounds, func(i, j int) bool {
		if bounds[i].open || bounds[j].open {
			return bounds[i].open && !bounds[j].open
		}
		return sc.sortOrder(bounds[i].v, bounds[j].v) < 0
	})
	// affected is the state of the interval the walk is in. held records an interval that already ended
	// with the version inside it, so a later interval cannot erase that interval's share of the union.
	affected, held := false, false
	for _, b := range bounds {
		cmp, resolved := 1, true // every version lies above the open start, which has no version to relate
		if !b.open {
			cmp, resolved = sc.relation(version, b.v)
		}
		if !resolved {
			// The scheme cannot place the version against this bound. Take the reading that keeps the
			// version affected: an opening bound counts as reached, and a closing bound (fixed, limit or
			// last_affected) keeps the version inside the interval it closes. RangesEvaluable reports the same
			// input as unresolved.
			switch b.kind {
			case 0:
				cmp = 0
			default:
				// The open interval, if any, still holds the version at its close. Keep that result and
				// start the next interval clear, as it would be in a range of its own.
				held = held || affected
				affected = false
				continue
			}
		}
		if cmp < 0 {
			// This bound is above the version. A later bound can still be unresolved at the same public
			// version (an opening that names another build tag), and that opening counts as reached, so
			// the walk continues instead of stopping here. Resolved relations follow the sort order, so a
			// later resolved bound is above the version too and changes nothing.
			continue
		}
		switch b.kind {
		case 0: // introduced: affected from here on (until a close)
			affected = true
		case 1: // fixed (exclusive): version >= fixed is NOT affected by this interval
			affected = false
		case 2: // last_affected (inclusive): affected up to and INCLUDING this version
			affected = cmp <= 0
			// A public PyPI bound matches every local build of its release but sorts below them, so later
			// bounds of those builds can still close an interval the version has passed. Keep this match.
			held = held || (cmp == 0 && sc.sortOrder(version, b.v) > 0)
		}
	}
	return held || affected
}
