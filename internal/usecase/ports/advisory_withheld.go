package ports

import (
	"context"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// AdvisoryPackageKey is one (ecosystem, package) lookup key in the owned advisory store's canonical form
// (see the AdvisoryStore KEY CONTRACT).
type AdvisoryPackageKey struct {
	Ecosystem string
	Package   string
}

// WithheldAdvisory is a source record an advisory import refused to merge into the catalog, kept by its
// source identity (SourceID, RecordID) with the reason and the identities involved. Advisory is the record
// as delivered, after normalization, so its affected blocks can still be evaluated against a version.
type WithheldAdvisory struct {
	SyncRunID  string `json:"-"` // Optional write guard for online sync runs.
	SourceID   string
	RecordID   string
	Reason     string
	Identities []string
	Advisory   advisory.Advisory
}

// JoinDocuments replaces only the incoming contributions of the same source
// record. A displacement with multiple documents has one conflict for all of them. It leaves a document that is already
// withheld alone, because that revision was refused after the displaced one had been accepted.
func (w WithheldAdvisory) JoinDocuments(incoming WithheldAdvisory) WithheldAdvisory {
	next := incoming.Advisory
	conflict := advisory.DocumentConflict{Reason: incoming.Reason, Identities: incoming.Identities}
	if next.Document == "" && len(next.Documents) == 0 {
		return incoming
	}
	if next.Document != "" {
		conflict.Documents = []string{next.Document}
		incoming.Advisory = advisory.JoinDocuments(w.Advisory, next)
	} else {
		withheld := make(map[string]bool, len(w.Advisory.Documents))
		for _, part := range w.Advisory.Documents {
			withheld[part.Document] = true
		}
		for _, part := range next.Documents {
			if !withheld[part.Document] {
				conflict.Documents = append(conflict.Documents, part.Document)
			}
		}
		slices.Sort(conflict.Documents)
		if len(withheld) > 0 {
			incoming.Advisory = advisory.JoinDocuments(next, w.Advisory)
		}
	}
	groups := w.remainingConflicts(conflict.Documents)
	if len(conflict.Documents) > 0 {
		groups = append(groups, conflict)
	}
	incoming.Advisory.WithheldConflicts = groups
	return incoming.summarizeConflicts()
}

// remainingConflicts removes replaced or accepted documents without changing
// the stored slices. Other members keep the evidence of the original decision.
func (w WithheldAdvisory) remainingConflicts(documents []string) []advisory.DocumentConflict {
	remove := make(map[string]bool, len(documents))
	for _, name := range documents {
		remove[name] = true
	}
	var groups []advisory.DocumentConflict
	for _, group := range w.Advisory.WithheldConflicts {
		group.Documents = slices.DeleteFunc(slices.Clone(group.Documents), func(name string) bool { return remove[name] })
		if len(group.Documents) > 0 {
			groups = append(groups, group)
		}
	}
	return groups
}

// WithoutDocument clears the resolved document and reports whether others remain withheld.
func (w WithheldAdvisory) WithoutDocument(document string) (WithheldAdvisory, bool) {
	rest, left := w.Advisory.WithoutDocument(document)
	if !left {
		return WithheldAdvisory{}, false
	}
	rest.WithheldConflicts = w.remainingConflicts([]string{document})
	w.Advisory = rest
	return w.summarizeConflicts(), true
}

// Aggregate only the remaining conflicts in a stable order, including
// identities supplied by the materializer that need not be advisory aliases.
func (w WithheldAdvisory) summarizeConflicts() WithheldAdvisory {
	var reasons []string
	ids := []string{}
	slices.SortFunc(w.Advisory.WithheldConflicts, func(a, b advisory.DocumentConflict) int {
		return strings.Compare(a.Documents[0], b.Documents[0])
	})
	for _, conflict := range w.Advisory.WithheldConflicts {
		reasons = append(reasons, conflict.Reason)
		ids = append(ids, conflict.Identities...)
	}
	slices.Sort(reasons)
	slices.Sort(ids)
	w.Reason = strings.Join(slices.Compact(reasons), ", ")
	w.Identities = slices.Compact(ids)
	return w
}

// AdvisoryWithheldRecorder is an OPTIONAL capability of an advisory materializer: it keeps a record the
// materializer refused, replacing any earlier entry for the same (SourceID, RecordID). A later successful
// materialization of that record removes the entry. If the advisory names its document, both apply to what that
// document contributed to the entry.
type AdvisoryWithheldRecorder interface {
	RecordWithheldAdvisory(ctx context.Context, withheld WithheldAdvisory) error
}

// AdvisoryWithheldStore is an OPTIONAL capability of an AdvisoryStore: it returns every withheld record
// that names at least one of the keys. A record naming several keys is returned once. The result is sorted
// by (SourceID, RecordID), so it does not depend on import order. An empty key list returns nothing.
type AdvisoryWithheldStore interface {
	WithheldAdvisories(ctx context.Context, keys []AdvisoryPackageKey) ([]WithheldAdvisory, error)
}

// WithheldRelationship states how a withheld record relates to the version a scan found.
type WithheldRelationship string

const (
	// WithheldAffects: the record's ranges include the installed version, so its finding is missing.
	WithheldAffects WithheldRelationship = "includes_version"
	// WithheldUndetermined: the record names the package but its ranges cannot be evaluated for the version.
	WithheldUndetermined WithheldRelationship = "undetermined"
	// WithheldExcludes: the record names the package and its evaluable ranges exclude the version.
	WithheldExcludes WithheldRelationship = "excludes_version"
)

// WithheldAdvisoryNotice is one scanned component named by one withheld record.
type WithheldAdvisoryNotice struct {
	SourceID     string               `json:"source_id"`
	RecordID     string               `json:"record_id"`
	Reason       string               `json:"reason"`
	Identities   []string             `json:"identities"`
	Ecosystem    string               `json:"ecosystem"`
	Package      string               `json:"package"`
	Version      string               `json:"version"`
	Relationship WithheldRelationship `json:"relationship"`
}

// HidesFinding reports whether the notice leaves the scan unable to claim complete coverage: the withheld
// record either includes the version or cannot be evaluated for it.
func (n WithheldAdvisoryNotice) HidesFinding() bool { return n.Relationship != WithheldExcludes }

// WithheldAdvisoryReporter is an OPTIONAL capability of a DetectionSource: it returns, for one SBOM, every
// component named by a record the source's catalog withheld. A source without a withheld-record store
// reports nothing.
type WithheldAdvisoryReporter interface {
	WithheldAdvisoryNotices(ctx context.Context, doc *sbom.SBOM) ([]WithheldAdvisoryNotice, error)
}
