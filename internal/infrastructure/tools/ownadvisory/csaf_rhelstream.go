package ownadvisory

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// rhelReleaseStreamProducts maps the Red Hat CPE products that name a fixed-minor support stream of RHEL to a
// short stream label. All of them keep shipping fixes for ONE minor release after the main line has moved on, so
// their package EVRs ("...el9_4") belong to that minor and to no other. RHEL 10 has its own product names. The
// list follows https://security.access.redhat.com/data/metrics/repository-to-cpe.json.
var rhelReleaseStreamProducts = map[string]string{
	"rhel_eus":             "EUS",
	"rhel_aus":             "AUS",
	"rhel_tus":             "TUS",
	"rhel_e4s":             "E4S",
	"rhel_e6s":             "E6S",
	"rhel_eus_long_life":   "EUS Long-Life",
	"enterprise_linux_eus": "EUS",
	"enterprise_linux_aus": "AUS",
	"enterprise_linux_e2s": "E2S",
	"enterprise_linux_e4s": "E4S",
	"enterprise_linux_e6s": "E6S",
}

// rhelStreamFromCPE recognises a Red Hat release-stream platform CPE ("cpe:/o:redhat:rhel_eus:9.4::baseos",
// "cpe:2.3:a:redhat:rhel_e4s:9.4:*:appstream:*:*:*:*:*"). It returns the major, the minor the CPE names (empty
// when the CPE carries only a major), and the stream label. Any other product returns ok=false.
func rhelStreamFromCPE(cpe string) (major, minor, stream string, ok bool) {
	parts, ok := splitPlatformCPE(cpe)
	if !ok || (parts[0] != "o" && parts[0] != "a") || parts[1] != "redhat" {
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

// platformCPEProduct returns the vendor and the product of a CPE, in lower case. It also reads a CPE that is too short
// or too unusual to associate a package with.
func platformCPEProduct(cpe string) (vendor, product string, ok bool) {
	s := strings.ToLower(strings.TrimSpace(cpe))
	rest, found := strings.CutPrefix(s, "cpe:2.3:")
	if !found {
		if rest, found = strings.CutPrefix(s, "cpe:/"); !found {
			return "", "", false
		}
	}
	parts := strings.Split(rest, ":")
	if len(parts) < 3 || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// rhelPlatformProduct reports whether a CPE product is a Red Hat Enterprise Linux platform, such as "enterprise_linux",
// "enterprise_linux_nvidia" or "rhel_els". A binding to one that the parser does not associate is accounted for in the
// coverage report instead of disappearing silently. Unrelated Red Hat products (OpenShift, Ansible, …) are not RHEL
// platforms and are not reported.
func rhelPlatformProduct(vendor, product string) bool {
	return vendor == "redhat" && (product == "enterprise_linux" || product == "rhel" ||
		strings.HasPrefix(product, "enterprise_linux_") || strings.HasPrefix(product, "rhel_"))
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
	CSAFReasonNoVersion           = "affected or fixed package without a usable version"
	CSAFReasonNotAffectedVariant  = "package that is also listed as not affected"
	CSAFReasonBlockedFix          = "package with another build whose fix has no usable version"
	CSAFReasonRangeEnd            = "package listed as first or last affected"
	CSAFReasonNoPlatformCPE       = "platform without a usable CPE"
	CSAFReasonNoPURL              = "package without a usable package URL"
)

// Coverage bounds. A real vendor feed can name thousands of bindings, so the report keeps a bounded number of
// platform entries and distinct bindings per entry. Counts at a bound are lower bounds and are flagged. At a
// bound the report keeps the entries and bindings that sort first, never the ones that arrived first, so the
// retained rows and totals do not depend on document order, merge order or map traversal.
const (
	maxCSAFCoverageEntries        = 256
	maxCSAFCoverageBindingsPerKey = 1024
	// maxCSAFCoverageText bounds each id and CPE, since a report lives as long as the run that merges it.
	maxCSAFCoverageText = 256
)

// Omit embedded URLs before shortening. Userinfo, paths and queries may
// contain credentials. A digest of the original keeps keys distinct after
// either redaction or truncation. Merging a bounded key leaves it unchanged.
func boundedCoverageText(text string) string {
	clean := text
	if strings.Contains(text, "://") {
		clean = "[URL redacted]"
	}
	if len(text) <= maxCSAFCoverageText && clean == text {
		return text
	}
	digest := sha256.Sum256([]byte(text))
	suffix := "...sha256:" + hex.EncodeToString(digest[:])
	return strings.ToValidUTF8(clean[:min(len(clean), maxCSAFCoverageText-len(suffix))], "") + suffix
}

// CSAFCoverage accounts for the Red Hat package bindings that a vulnerability of a CSAF input lists as affected
// or fixed, but that the parser could not turn into a matchable (ecosystem, package) association. Bindings to
// platforms other than Red Hat Enterprise Linux are out of scope and not listed. It counts DISTINCT bindings
// (composite product ids), so replaying a document, or reading the same documents in another order, yields the
// same report.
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

// SampleLabel also bounds platform names from reports assembled outside the parser.
func (p CSAFUnresolvedPlatform) SampleLabel() string {
	if p.PlatformCPE != "" {
		return boundedCoverageText(p.PlatformCPE)
	}
	return boundedCoverageText(p.PlatformID)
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

// BindingCount is the number of unresolved bindings across the retained entries. A binding that different
// vulnerabilities leave out for different reasons counts once for each. It is a lower bound when Truncated
// reports true.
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
	key := csafCoverageKey{platformID: boundedCoverageText(platformID), platformCPE: boundedCoverageText(platformCPE), reason: reason}
	binding = boundedCoverageText(binding)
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
		if _, found := c.index[key]; !found && len(c.index) >= maxCSAFCoverageEntries {
			if largest, ok := c.largestKey(); ok && !key.before(largest) {
				// Neither this key nor one after it can enter.
				c.EntriesTruncated = true
				break
			}
		}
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

// csafRPMInScope excludes known non-RPM packages and other vendors from
// coverage. Missing or malformed package URLs can still describe RHEL builds.
func csafRPMInScope(purl string) bool {
	path, isPURL := strings.CutPrefix(strings.ToLower(purl), "pkg:")
	if kind, name, ok := strings.Cut(strings.TrimLeft(path, "/"), "/"); ok && isPURL {
		if end := strings.IndexAny(name, "@?#"); end >= 0 {
			name = name[:end]
		}
		vendor, _, hasVendor := strings.Cut(name, "/")
		// Only a nonempty namespace identifies another vendor. Decoding it
		// here affects the warning, not the packages accepted for matching.
		vendor = strings.TrimSpace(decodePURLSegment(vendor))
		if kind != "rpm" || hasVendor && vendor != "" && !strings.EqualFold(vendor, "redhat") {
			return false
		}
	}
	return true
}
