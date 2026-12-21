package ownadvisory

import (
	"container/heap"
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
// platform entries and distinct bindings per entry. Counts at a bound are lower bounds and are flagged. At a
// bound the report keeps the entries and bindings that sort first, never the ones that arrived first, so the
// retained rows and totals do not depend on document order, merge order or map traversal.
const (
	maxCSAFCoverageEntries        = 256
	maxCSAFCoverageBindingsPerKey = 1024
)

// CSAFCoverage accounts for the Red Hat package bindings a CSAF input names but the parser could not turn
// into a matchable (ecosystem, package) association. It counts DISTINCT bindings (composite product ids), so
// replaying a document, or reading the same documents in another order, yields the same report.
type CSAFCoverage struct {
	Unresolved []CSAFUnresolvedPlatform
	// EntriesTruncated is set once more than maxCSAFCoverageEntries distinct platform/reason entries were
	// seen. The entries past the bound in (reason, platform id, platform CPE) order are dropped. It is a
	// flag, not a count: dropped entries are not stored, so a count could not tell a new platform from a
	// replayed one, and merging the same report twice must not change it.
	EntriesTruncated bool

	index map[csafCoverageKey]*csafCoverageEntry
}

// CSAFUnresolvedPlatform is one platform stream (or package class) whose bindings were not associated.
type CSAFUnresolvedPlatform struct {
	PlatformID  string // platform product_id, e.g. "BaseOS-9.4.0.Z.EUS"
	PlatformCPE string // platform CPE as published
	Reason      string // one of the CSAFReason* constants
	Bindings    int    // distinct composite product ids, capped at maxCSAFCoverageBindingsPerKey (the smallest ids)
	AtBound     bool   // Bindings reached the cap; the true count may be larger
}

type csafCoverageKey struct {
	platformID, platformCPE, reason string
}

// before orders keys as the published rows are sorted: reason, then platform id, then platform CPE.
func (k csafCoverageKey) before(other csafCoverageKey) bool {
	if k.reason != other.reason {
		return k.reason < other.reason
	}
	if k.platformID != other.platformID {
		return k.platformID < other.platformID
	}
	return k.platformCPE < other.platformCPE
}

type csafCoverageEntry struct {
	bindings map[string]bool
	retained bindingMaxHeap // the same ids as bindings; the root is the largest, the first to evict
	atBound  bool
}

// bindingMaxHeap is a max-heap of binding ids, so a capped entry finds the id to evict in O(log n).
type bindingMaxHeap []string

func (h bindingMaxHeap) Len() int           { return len(h) }
func (h bindingMaxHeap) Less(i, j int) bool { return h[i] > h[j] }
func (h bindingMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *bindingMaxHeap) Push(x any)        { *h = append(*h, x.(string)) }
func (h *bindingMaxHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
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

// record adds one binding. At either bound it keeps the smallest keys and ids. A key or id among the
// smallest of everything seen is admitted when it arrives and never evicted later, because nothing seen
// before it can outrank it. So the retained set, and each flag, depend only on the distinct inputs.
func (c *CSAFCoverage) record(platformID, platformCPE, reason, binding string) {
	if c.index == nil {
		c.index = map[csafCoverageKey]*csafCoverageEntry{}
	}
	key := csafCoverageKey{platformID: platformID, platformCPE: platformCPE, reason: reason}
	entry, found := c.index[key]
	if !found {
		if len(c.index) >= maxCSAFCoverageEntries {
			c.EntriesTruncated = true
			largest, ok := c.largestKey()
			if !ok || !key.before(largest) {
				return
			}
			delete(c.index, largest)
		}
		entry = &csafCoverageEntry{bindings: map[string]bool{}}
		c.index[key] = entry
	}
	if entry.bindings[binding] {
		return
	}
	if len(entry.bindings) >= maxCSAFCoverageBindingsPerKey {
		entry.atBound = true
		if binding >= entry.retained[0] {
			return
		}
		delete(entry.bindings, heap.Pop(&entry.retained).(string))
	}
	entry.bindings[binding] = true
	heap.Push(&entry.retained, binding)
}

// largestKey returns the retained key that sorts last. It scans at most maxCSAFCoverageEntries keys and
// runs only when a new key arrives at the entry bound.
func (c *CSAFCoverage) largestKey() (csafCoverageKey, bool) {
	var largest csafCoverageKey
	found := false
	for key := range c.index {
		if !found || largest.before(key) {
			largest, found = key, true
		}
	}
	return largest, found
}

// Merge folds another report into c. Distinct bindings stay distinct, so merging a report twice is idempotent.
// The other report holds the smallest keys and ids of its own input, which include every key and id that
// ranks among the smallest of the union, so merging retained sets gives the same result as recording the
// union directly, in any order.
func (c *CSAFCoverage) Merge(other CSAFCoverage) {
	keys := make([]csafCoverageKey, 0, len(other.index))
	for key := range other.index {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].before(keys[j]) })
	for _, key := range keys {
		entry := other.index[key]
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
		return csafCoverageKey{platformID: out[i].PlatformID, platformCPE: out[i].PlatformCPE, reason: out[i].Reason}.before(
			csafCoverageKey{platformID: out[j].PlatformID, platformCPE: out[j].PlatformCPE, reason: out[j].Reason})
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
