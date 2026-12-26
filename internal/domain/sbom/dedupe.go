package sbom

import (
	"slices"
	"strings"
	"unicode"
)

// DedupeComponents collapses duplicate component entries for the SAME package into one, unioning
// their license data. SBOM generators (notably Syft) routinely emit the same package as several
// components from different evidence sources – e.g. one entry carrying the resolved license and a
// second carrying none. Left as-is, the license-less twin reads as an "UNKNOWN license" everywhere
// downstream (license coverage, the component audit, and the Excel export) even though the package's
// license WAS detected on its sibling – the phantom-UNKNOWN customers reported.
//
// Identity is the PURL when present (same PURL ⇒ same package), else name@version as a fallback for
// the rare PURL-less entry. Components with no identity at all (no PURL, no name+version) are kept
// as-is. The first occurrence wins for scalar fields; a later occurrence only FILLS values the first
// left empty (license list, location, layer, license provenance) – so merging a licensed entry with
// an empty one yields the licensed result and never drops information. Scope is the exception:
// MergeScope decides it, so a shipping copy is never hidden behind a test-only one that came first.
//
// Layer note (Epic D): identity intentionally does NOT include LayerID – the phantom-UNKNOWN twin is
// precisely a same-package entry with an empty LayerID, so keying on layer would stop the merge and
// reintroduce the bug. The trade is that a package legitimately present in two layers under the same
// identity keeps only the first LayerID; near-zero in practice (same PURL+version across layers is
// uncommon) and acceptable versus the customer-facing UNKNOWN noise.
func DedupeComponents(comps []Component) []Component {
	out := make([]Component, 0, len(comps))
	index := make(map[string]int, len(comps)) // identity key -> position in out
	evidence := LicenseEvidenceIndex{}
	for _, c := range comps {
		key := componentIdentity(c)
		if key == "" { // unidentifiable: never merge (could collapse distinct anonymous entries)
			out = append(out, c)
			continue
		}
		if pos, ok := index[key]; ok {
			out[pos] = mergeComponents(out[pos], c, evidence.at(pos, out[pos]))
			continue
		}
		index[key] = len(out)
		out = append(out, c)
	}
	return out
}

// componentIdentity is the merge key: the PURL if set (authoritative package identity), else
// name@version. Returns "" when the component has neither, so it is never merged with another.
func componentIdentity(c Component) string {
	if c.PURL != "" {
		return "purl\x00" + c.PURL
	}
	if c.Name != "" && c.Version != "" {
		return "nv\x00" + c.Name + "\x00" + c.Version
	}
	return ""
}

// mergeComponents folds src into dst: licenses are unioned (deduped), and any scalar field dst left
// empty is filled from src. dst (the earlier occurrence) otherwise wins, keeping the result stable
// and order-preserving, except for the scope (and the Location that records it), which MergeScope
// decides.
func mergeComponents(dst, src Component, seen map[LicenseEvidence]struct{}) Component {
	dst.mergeLicenseData(src, seen)
	dst.Locations = uniqueSorted(append(append(append([]string(nil), dst.Locations...), dst.Location), append(append([]string(nil), src.Locations...), src.Location)...))
	if dst.CPE == "" {
		dst.CPE = src.CPE
	}
	// Scope is not decided by position: which copy came first is input order, not a fact about the package.
	// Location moves with the scope because it names the manifest the scope was derived from.
	if scope := MergeScope(dst.Scope, src.Scope); scope != dst.Scope {
		dst.Scope = scope
		if src.Location != "" {
			dst.Location = src.Location
		}
	}
	if dst.Location == "" {
		dst.Location = src.Location
	}
	if dst.Location == "" && len(dst.Locations) > 0 {
		dst.Location = dst.Locations[0]
	}
	if dst.LayerID == "" {
		dst.LayerID = src.LayerID
	}
	// Supplier + its provenance move together so the source label always describes the value it accompanies.
	if dst.Supplier == "" {
		dst.Supplier = src.Supplier
		dst.SupplierSource = src.SupplierSource
	}
	// Integrity digests: adopt the twin's when this entry has none, so a Syft phantom-UNKNOWN twin that
	// carries the only checksum/SHA1 doesn't drop it on merge (mirrors the license union above).
	if dst.SHA1 == "" {
		dst.SHA1 = src.SHA1
	}
	if len(dst.Checksums) == 0 {
		dst.Checksums = src.Checksums
	}
	// First-party is a true OR: if either evidence source identifies it as the project's own module.
	dst.FirstParty = dst.FirstParty || src.FirstParty
	return dst
}

// DeclareLicense keeps the original package statement separate from policy normalization.
func (dst *Component) DeclareLicense(source, file, value string) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 4096 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return
	}
	evidence := LicenseEvidence{Value: value, Source: source, Path: file}
	if strings.Contains(value, " OR ") || strings.Contains(value, " AND ") || strings.Contains(value, " WITH ") {
		evidence.Expression = value
	}
	dst.MergeLicenseData(Component{
		Licenses:        []License{{Name: value, RawValue: value}},
		LicenseEvidence: []LicenseEvidence{evidence},
		LicenseSource:   source, LicenseConfidence: "declared",
	})
}

// MergeLicenseData combines the sources for two observations of one package identity.
func (dst *Component) MergeLicenseData(src Component) {
	dst.mergeLicenseData(src, nil)
}

// LicenseEvidenceIndex remembers the license evidence each component of a list already carries, keyed by
// its position. A caller that folds many observations into one component (one per lockfile that lists it)
// merges through the index, so each merge costs the size of the new observation instead of a search of
// everything collected so far, which made N lockfiles cost about N²/2 comparisons.
type LicenseEvidenceIndex map[int]map[LicenseEvidence]struct{}

// Merge is dst.MergeLicenseData(src) for the component at position pos.
func (x LicenseEvidenceIndex) Merge(pos int, dst *Component, src Component) {
	dst.mergeLicenseData(src, x.at(pos, *dst))
}

// at returns the evidence set for position pos, built from c on first use.
func (x LicenseEvidenceIndex) at(pos int, c Component) map[LicenseEvidence]struct{} {
	seen, ok := x[pos]
	if !ok {
		seen = evidenceSet(c.LicenseEvidence)
		x[pos] = seen
	}
	return seen
}

func evidenceSet(evidence []LicenseEvidence) map[LicenseEvidence]struct{} {
	seen := make(map[LicenseEvidence]struct{}, len(evidence))
	for _, e := range evidence {
		seen[e] = struct{}{}
	}
	return seen
}

// mergeLicenseData merges src into dst. seen holds the evidence dst already carries and is updated with
// what is added; nil searches dst instead, which is cheaper for a single merge.
func (dst *Component) mergeLicenseData(src Component, seen map[LicenseEvidence]struct{}) {
	dst.NPMInstallPaths = append(dst.NPMInstallPaths, src.NPMInstallPaths...)
	dst.Licenses = unionLicenses(dst.Licenses, src.Licenses)
	for _, e := range src.LicenseEvidence {
		if seen == nil {
			if !slices.Contains(dst.LicenseEvidence, e) {
				dst.LicenseEvidence = append(dst.LicenseEvidence, e)
			}
		} else if _, dup := seen[e]; !dup {
			seen[e] = struct{}{}
			dst.LicenseEvidence = append(dst.LicenseEvidence, e)
		}
	}
	if dst.LicenseSource == "" || dst.LicenseSource == LicenseSourceLicenseFile && src.LicenseSource == LicenseSourceManifest {
		dst.LicenseSource = src.LicenseSource
	}
	if dst.LicenseConfidence == "" || dst.LicenseConfidence == "unknown" {
		dst.LicenseConfidence = src.LicenseConfidence
	}
	if src.LicenseConfidence == "review" || len(dst.LicenseEvidence) > 0 && len(dst.Licenses) > 1 {
		dst.LicenseConfidence = "review"
	}
	if dst.LicenseConfidencePct == 0 {
		dst.LicenseConfidencePct = src.LicenseConfidencePct
	}
	if len(dst.Licenses) > 0 {
		dst.UnknownReason = ""
	} else if dst.UnknownReason == "" {
		dst.UnknownReason = src.UnknownReason
	}
}

// unionLicenses concatenates two license lists, dropping duplicates (by SPDXID, else Name).
func unionLicenses(a, b []License) []License {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]License, 0, len(a)+len(b))
	add := func(licenses []License) {
		for _, l := range licenses {
			key := l.SPDXID
			if key == "" {
				key = l.Name
			}
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, l)
		}
	}
	add(a)
	add(b)
	return out
}
