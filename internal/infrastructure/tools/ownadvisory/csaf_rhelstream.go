package ownadvisory

import (
	"sort"
	"strings"
)

// rhelReleaseStreamProducts maps the Red Hat CPE products that name a fixed-minor support stream of RHEL to a
// short stream label. Extended Update Support (rhel_eus), Advanced and Telecommunications Update Support
// (rhel_aus, rhel_tus), Update Services for SAP Solutions (rhel_e4s) and EUS Long-Life (rhel_eus_long_life)
// all keep shipping fixes for ONE minor release after the main line has moved on, so their package EVRs
// ("...el9_4") belong to that minor and to no other.
var rhelReleaseStreamProducts = map[string]string{
	"rhel_eus":           "EUS",
	"rhel_aus":           "AUS",
	"rhel_tus":           "TUS",
	"rhel_e4s":           "E4S",
	"rhel_eus_long_life": "EUS Long-Life",
}

// rhelStreamFromCPE recognises a Red Hat release-stream platform CPE ("cpe:/o:redhat:rhel_eus:9.4::baseos",
// "cpe:2.3:a:redhat:rhel_e4s:9.4:*:appstream:*:*:*:*:*"). It returns the major, the minor the CPE names (empty
// when the CPE carries only a major), and the stream label. Any other product returns ok=false.
func rhelStreamFromCPE(cpe string) (major, minor, stream string, ok bool) {
	parts, ok := splitPlatformCPE(cpe)
	if !ok || parts[1] != "redhat" {
		return "", "", "", false
	}
	stream, known := rhelReleaseStreamProducts[parts[2]]
	if !known {
		return "", "", "", false
	}
	version := parts[3]
	major, rest, hasMinor := strings.Cut(version, ".")
	if !allASCIIDigits(major) {
		return "", "", "", false
	}
	if hasMinor {
		minor, _, _ = strings.Cut(rest, ".")
		if !allASCIIDigits(minor) {
			return "", "", "", false
		}
	}
	return major, minor, stream, true
}

// rhelUnsupportedPlatformCPE reports whether a CPE names a Red Hat Enterprise Linux platform family that the
// parser does not associate (for example a future "rhel_*" stream product). Those bindings are accounted for
// in the coverage report instead of disappearing silently. Unrelated Red Hat products (OpenShift, Ansible, …)
// are not RHEL platforms and are not reported.
func rhelUnsupportedPlatformCPE(cpe string) bool {
	parts, ok := splitPlatformCPE(cpe)
	if !ok || parts[1] != "redhat" {
		return false
	}
	product := parts[2]
	return product == "enterprise_linux" || strings.HasPrefix(product, "rhel_") || product == "rhel"
}

// splitPlatformCPE strips the CPE 2.2 URI or 2.3 formatted-string prefix and returns the
// part:vendor:product:version… components, requiring at least four.
func splitPlatformCPE(cpe string) ([]string, bool) {
	s := strings.TrimSpace(cpe)
	switch {
	case strings.HasPrefix(s, "cpe:2.3:"):
		s = s[len("cpe:2.3:"):]
	case strings.HasPrefix(s, "cpe:/"):
		s = s[len("cpe:/"):]
	default:
		return nil, false
	}
	parts := strings.Split(s, ":")
	if len(parts) < 4 {
		return nil, false
	}
	return parts, true
}

// rhelStreamEcosystem keys a release-stream platform to its exact minor release ("Red Hat:9.4"). The minor
// may come from the CPE, the platform product id or the platform name; every source that names one must
// agree. A stream binding is never widened to the major-wide key: an EUS fix for 9.4 says nothing about the
// main 9.x line or a neighbouring EUS minor, so a stream without one agreed minor is not associated at all.
func rhelStreamEcosystem(major, cpeMinor, productID, productName string) (string, bool) {
	minors := map[string]bool{}
	if cpeMinor != "" {
		minors[cpeMinor] = true
	}
	for _, label := range []string{productID, productName} {
		minor, found, ambiguous := rhelMinorFromPlatformLabel(label, major)
		if ambiguous {
			return "", false
		}
		if found {
			minors[minor] = true
		}
	}
	if len(minors) != 1 {
		return "", false
	}
	for minor := range minors {
		return "Red Hat:" + major + "." + minor, true
	}
	return "", false
}

// Coverage reasons for a Red Hat package binding the parser could not associate. They are stable strings so
// a report, a test and an operator see the same explanation.
const (
	CSAFReasonUnsupportedPlatform = "unsupported Red Hat Enterprise Linux platform"
	CSAFReasonStreamMinor         = "release stream does not name one minor release"
	CSAFReasonModularPackage      = "modular package stream"
	CSAFReasonReleaseMismatch     = "package release does not match the platform major"
)

// Coverage bounds. A real vendor feed can name thousands of bindings, so the report keeps a bounded number of
// platform entries and distinct bindings per entry. Counts at a bound are lower bounds and are flagged.
const (
	maxCSAFCoverageEntries        = 256
	maxCSAFCoverageBindingsPerKey = 1024
)

// CSAFCoverage accounts for the Red Hat package bindings a CSAF input names but the parser could not turn
// into a matchable (ecosystem, package) association. It counts DISTINCT bindings (composite product ids), so
// replaying a document, or reading the same documents in another order, yields the same report.
type CSAFCoverage struct {
	Unresolved []CSAFUnresolvedPlatform
	// EntriesTruncated is set once a platform/reason entry was dropped after maxCSAFCoverageEntries
	// distinct entries. It is a flag, not a count: dropped entries are not stored, so a count could not
	// tell a new platform from a replayed one, and merging the same report twice must not change it.
	EntriesTruncated bool

	index map[csafCoverageKey]*csafCoverageEntry
}

// CSAFUnresolvedPlatform is one platform stream (or package class) whose bindings were not associated.
type CSAFUnresolvedPlatform struct {
	PlatformID  string // platform product_id, e.g. "BaseOS-9.4.0.Z.EUS"
	PlatformCPE string // platform CPE as published
	Reason      string // one of the CSAFReason* constants
	Bindings    int    // distinct composite product ids, capped at maxCSAFCoverageBindingsPerKey
	AtBound     bool   // Bindings reached the cap; the true count may be larger
}

type csafCoverageKey struct {
	platformID, platformCPE, reason string
}

type csafCoverageEntry struct {
	bindings map[string]bool
	atBound  bool
}

// BindingCount is the number of distinct unresolved bindings across the retained entries. It is a
// lower bound when Truncated reports true.
func (c CSAFCoverage) BindingCount() int {
	total := 0
	for _, entry := range c.Unresolved {
		total += entry.Bindings
	}
	return total
}

// Truncated reports whether the report dropped an entry or capped an entry's bindings, so
// BindingCount understates the true number of unresolved bindings.
func (c CSAFCoverage) Truncated() bool {
	if c.EntriesTruncated {
		return true
	}
	for _, entry := range c.Unresolved {
		if entry.AtBound {
			return true
		}
	}
	return false
}

// Empty reports whether every Red Hat binding was associated.
func (c CSAFCoverage) Empty() bool { return len(c.Unresolved) == 0 && !c.EntriesTruncated }

func (c *CSAFCoverage) record(platformID, platformCPE, reason, binding string) {
	if c.index == nil {
		c.index = map[csafCoverageKey]*csafCoverageEntry{}
	}
	key := csafCoverageKey{platformID: platformID, platformCPE: platformCPE, reason: reason}
	entry, found := c.index[key]
	if !found {
		if len(c.index) >= maxCSAFCoverageEntries {
			c.EntriesTruncated = true
			return
		}
		entry = &csafCoverageEntry{bindings: map[string]bool{}}
		c.index[key] = entry
	}
	if entry.bindings[binding] {
		return
	}
	if len(entry.bindings) >= maxCSAFCoverageBindingsPerKey {
		entry.atBound = true
		return
	}
	entry.bindings[binding] = true
}

// Merge folds another report into c. Distinct bindings stay distinct, so merging a report twice is idempotent.
func (c *CSAFCoverage) Merge(other CSAFCoverage) {
	for key, entry := range other.index {
		ids := make([]string, 0, len(entry.bindings))
		for id := range entry.bindings {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			c.record(key.platformID, key.platformCPE, key.reason, id)
		}
		if entry.atBound {
			if mine := c.index[key]; mine != nil {
				mine.atBound = true
			}
		}
	}
	if other.EntriesTruncated {
		c.EntriesTruncated = true
	}
	c.publish()
}

// publish rebuilds the sorted public view from the index.
func (c *CSAFCoverage) publish() {
	out := make([]CSAFUnresolvedPlatform, 0, len(c.index))
	for key, entry := range c.index {
		out = append(out, CSAFUnresolvedPlatform{
			PlatformID:  key.platformID,
			PlatformCPE: key.platformCPE,
			Reason:      key.reason,
			Bindings:    len(entry.bindings),
			AtBound:     entry.atBound,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Reason != out[j].Reason {
			return out[i].Reason < out[j].Reason
		}
		if out[i].PlatformID != out[j].PlatformID {
			return out[i].PlatformID < out[j].PlatformID
		}
		return out[i].PlatformCPE < out[j].PlatformCPE
	})
	c.Unresolved = out
}

// csafRPMCoverage walks a document's default_component_of relationships and records every Red Hat rpm binding
// whose platform or package identity could not be associated, with the reason. Source products and bindings to
// non-RHEL platforms are not coverage gaps and are not recorded.
func csafRPMCoverage(cpeByProduct, purlByProduct, nameByProduct map[string]string, rels map[string]csafRel) CSAFCoverage {
	var coverage CSAFCoverage
	ids := make([]string, 0, len(rels))
	for id := range rels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rel := rels[id]
		if !strings.HasPrefix(purlByProduct[rel.pkgRef], "pkg:rpm/redhat/") {
			continue
		}
		if _, reason := classifyRPMProduct(purlByProduct, cpeByProduct, nameByProduct, rels, id); reason != "" {
			coverage.record(rel.platformRef, strings.TrimSpace(cpeByProduct[rel.platformRef]), reason, id)
		}
	}
	coverage.publish()
	return coverage
}
