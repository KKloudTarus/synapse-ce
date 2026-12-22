package ownadvisory

import (
	"context"
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.WithheldAdvisoryReporter = (*Source)(nil)

// WithheldAdvisoryNotices returns one notice per (withheld record, scanned package version) for every record
// the catalog withheld that names a package this scan looked up. The keys are the ones Scan queries, so a
// notice never names a package the scan did not match against. A store without withheld records reports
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
	seen := map[noticeKey]struct{}{}
	var out []ports.WithheldAdvisoryNotice
	for _, lookup := range lookups {
		for _, record := range byKey[ports.AdvisoryPackageKey{Ecosystem: lookup.ecosystem, Package: lookup.name}] {
			key := noticeKey{record.SourceID, record.RecordID, lookup.ecosystem, lookup.name, lookup.version}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, ports.WithheldAdvisoryNotice{
				SourceID:     record.SourceID,
				RecordID:     record.RecordID,
				Reason:       record.Reason,
				Identities:   append([]string(nil), record.Identities...),
				Ecosystem:    lookup.ecosystem,
				Package:      lookup.name,
				Version:      lookup.version,
				Relationship: withheldRelationship(record.Advisory, lookup),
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

// withheldRelationship evaluates the withheld record's own affected blocks for the scanned version with the
// matcher Scan uses. A block whose ranges have no sound comparator for the version leaves the relationship
// undetermined, because the record could still include it.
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
		if !advisory.RangesEvaluable(block.Ecosystem, lookup.version, block.Ranges) {
			return ports.WithheldUndetermined
		}
	}
	return ports.WithheldExcludes
}
