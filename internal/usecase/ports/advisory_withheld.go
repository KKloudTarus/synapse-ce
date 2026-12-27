package ports

import (
	"context"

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
	SourceID   string
	RecordID   string
	Reason     string
	Identities []string
	Advisory   advisory.Advisory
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
