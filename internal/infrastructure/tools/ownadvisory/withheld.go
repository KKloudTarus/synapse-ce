package ownadvisory

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.WithheldAdvisoryReporter = (*Source)(nil)

// WithheldAdvisoryNotices returns one notice per (withheld record, scanned package version) for every record
// the catalog withheld that names a package this scan looked up. The keys are the ones Scan queries, so a
// notice never names a package the scan did not match against. A version found for several architectures gets
// the strongest relationship among them. A record the catalog covers for all of them (catalogCovers) gives no
// notice. A store without withheld records reports
// nothing, and so does a scan whose packages no withheld record names. The store is read once per scan.
// Notices are sorted by package, version and source identity, so the output does not depend on import order.
func (s *Source) WithheldAdvisoryNotices(ctx context.Context, doc *sbom.SBOM) ([]ports.WithheldAdvisoryNotice, error) {
	store, ok := s.store.(ports.AdvisoryWithheldStore)
	if !ok || doc == nil {
		return nil, nil
	}
	var lookups []packageLookup
	keys := map[ports.AdvisoryPackageKey]struct{}{}
	for _, c := range doc.Components {
		for _, lookup := range packageLookups(c) {
			lookups = append(lookups, lookup)
			keys[ports.AdvisoryPackageKey{Ecosystem: lookup.ecosystem, Package: lookup.name}] = struct{}{}
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	query := make([]ports.AdvisoryPackageKey, 0, len(keys))
	for key := range keys {
		query = append(query, key)
	}
	sort.Slice(query, func(i, j int) bool {
		if query[i].Ecosystem != query[j].Ecosystem {
			return query[i].Ecosystem < query[j].Ecosystem
		}
		return query[i].Package < query[j].Package
	})
	withheld, err := store.WithheldAdvisories(ctx, query)
	if err != nil {
		return nil, err
	}
	if len(withheld) == 0 {
		return nil, nil
	}
	byKey := map[ports.AdvisoryPackageKey][]ports.WithheldAdvisory{}
	for _, record := range withheld {
		if record.Advisory.Withdrawn {
			continue // a withdrawn record would match nothing, so withholding it hides no finding
		}
		named := map[ports.AdvisoryPackageKey]struct{}{}
		for _, affected := range record.Advisory.Affected {
			key := ports.AdvisoryPackageKey{Ecosystem: affected.Ecosystem, Package: affected.Package}
			if _, dup := named[key]; dup {
				continue
			}
			named[key] = struct{}{}
			byKey[key] = append(byKey[key], record)
		}
	}
	type noticeKey struct{ source, record, ecosystem, name, version string }
	type evaluation struct {
		noticeKey
		architecture string
	}
	evaluated := map[evaluation]struct{}{}
	position := map[noticeKey]int{}                            // index in out
	live := map[ports.AdvisoryPackageKey][]advisory.Advisory{} // catalog advisories, read once per package
	var out []ports.WithheldAdvisoryNotice
	for _, lookup := range lookups {
		packageKey := ports.AdvisoryPackageKey{Ecosystem: lookup.ecosystem, Package: lookup.name}
		for _, record := range byKey[packageKey] {
			key := noticeKey{record.SourceID, record.RecordID, lookup.ecosystem, lookup.name, lookup.version}
			if _, dup := evaluated[evaluation{key, lookup.architecture}]; dup {
				continue
			}
			evaluated[evaluation{key, lookup.architecture}] = struct{}{}
			relationship := withheldRelationship(record.Advisory, lookup)
			if relationship != ports.WithheldExcludes {
				advs, read := live[packageKey]
				if !read {
					if advs, err = s.store.ByPackage(ctx, lookup.ecosystem, lookup.name); err != nil {
						return nil, err
					}
					live[packageKey] = advs
				}
				if catalogCovers(advs, record.Advisory, lookup) {
					continue
				}
			}
			if index, ok := position[key]; ok {
				if withheldStrength[relationship] > withheldStrength[out[index].Relationship] {
					out[index].Relationship = relationship
				}
				continue
			}
			position[key] = len(out)
			out = append(out, ports.WithheldAdvisoryNotice{
				SourceID:     record.SourceID,
				RecordID:     record.RecordID,
				Reason:       record.Reason,
				Identities:   append([]string(nil), record.Identities...),
				Ecosystem:    lookup.ecosystem,
				Package:      lookup.name,
				Version:      lookup.version,
				Relationship: relationship,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Ecosystem != b.Ecosystem:
			return a.Ecosystem < b.Ecosystem
		case a.Package != b.Package:
			return a.Package < b.Package
		case a.Version != b.Version:
			return a.Version < b.Version
		case a.SourceID != b.SourceID:
			return a.SourceID < b.SourceID
		default:
			return a.RecordID < b.RecordID
		}
	})
	return out, nil
}

// withheldStrength orders relationships by how much they may hide.
var withheldStrength = map[ports.WithheldRelationship]int{
	ports.WithheldExcludes: 1, ports.WithheldUndetermined: 2, ports.WithheldAffects: 3,
}

// catalogCovers reports whether withholding the record hides nothing for this lookup, for example after another
// source delivered the same record in a form that merged. The record's own id and every CVE it names must be
// carried by live advisories that match the version, have at least its severity and CVSS score, and hold every
// block of the record that applies here. An older copy with a narrower range or a lower rating therefore keeps
// the notice.
func catalogCovers(advs []advisory.Advisory, withheld advisory.Advisory, lookup packageLookup) bool {
	severity := func(a advisory.Advisory) int {
		return shared.SeverityRank(rawFinding(a, sbom.Component{}, "", nil, nil).Severity)
	}
	missing := map[string]bool{}
	for _, id := range append([]string{withheld.ID}, vulnerability.CVEIDs([]string{withheld.ID}, withheld.Aliases)...) {
		missing[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	for _, a := range advs {
		var carried []string
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			if id = strings.ToUpper(strings.TrimSpace(id)); missing[id] {
				carried = append(carried, id)
			}
		}
		// Most advisories of a package carry none of the ids, so the costly comparisons come after this check.
		if len(carried) == 0 || a.Withdrawn || a.CVSSScore < withheld.CVSSScore || severity(a) < severity(withheld) || !holdsApplicableBlocks(a, withheld, lookup) {
			continue
		}
		if affected, _, _ := a.MatchDetails(lookup.ecosystem, lookup.name, lookup.version, lookup.architecture); !affected {
			continue
		}
		for _, id := range carried {
			delete(missing, id)
		}
	}
	return len(missing) == 0
}

// holdsApplicableBlocks reports whether live holds every affected block of withheld that applies to the lookup.
func holdsApplicableBlocks(live, withheld advisory.Advisory, lookup packageLookup) bool {
	for _, block := range withheld.Affected {
		if block.Ecosystem != lookup.ecosystem || block.Package != lookup.name || !advisory.ArchitectureApplies(block.Architectures, lookup.architecture) {
			continue
		}
		if !slices.ContainsFunc(live.Affected, func(other advisory.AffectedPackage) bool { return advisory.SameAffected(block, other) }) {
			return false
		}
	}
	return true
}

// withheldRelationship evaluates the withheld record's own affected blocks for the scanned version with the
// matcher Scan uses. A block whose ranges have no sound comparator for the version leaves the relationship
// undetermined, because the record could still include it. A GIT range lists commits, which no package version
// can be compared with, so it is ignored when the block also has version ranges and all of them can be read.
func withheldRelationship(a advisory.Advisory, lookup packageLookup) ports.WithheldRelationship {
	if affected, _, _ := a.MatchDetails(lookup.ecosystem, lookup.name, lookup.version, lookup.architecture); affected {
		return ports.WithheldAffects
	}
	for _, block := range a.Affected {
		if block.Ecosystem != lookup.ecosystem || block.Package != lookup.name {
			continue
		}
		if !advisory.ArchitectureApplies(block.Architectures, lookup.architecture) {
			continue
		}
		ranges, readable := make([]advisory.Range, 0, len(block.Ranges)), true
		for _, current := range block.Ranges {
			if current.Type != "GIT" {
				ranges, readable = append(ranges, current), readable && advisory.RangeReadable(block.Ecosystem, current)
			}
		}
		if len(ranges) == 0 || !readable {
			ranges = block.Ranges // the commits may be all that places the version, so the relationship stays open
		}
		if !advisory.RangesEvaluable(block.Ecosystem, lookup.version, ranges) {
			return ports.WithheldUndetermined
		}
	}
	return ports.WithheldExcludes
}
