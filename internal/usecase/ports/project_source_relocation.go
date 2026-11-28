package ports

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ProjectSourceRelocateAuditAction records one analysis whose captured source moved to another backend.
const ProjectSourceRelocateAuditAction = "project.source.relocate"

// ErrSourceAlreadyRelocated reports that the analysis already names the target backend with the same
// head and base manifests: another run moved it.
var ErrSourceAlreadyRelocated = errors.New("project source already relocated")

// SourceRelocationPage is one page of a tenant's relocation listing. Candidates are the scanned rows that
// need a move; LastScanned is the last row scanned, matched or not, and is the cursor of the next page.
// Scanned is how many rows the page scanned: fewer than the limit means the listing is done.
type SourceRelocationPage struct {
	Candidates  []projectanalysis.Analysis
	LastScanned string
	Scanned     int
}

// SourceRelocationExpectation is what a relocation saw before it copied: the analysis named FromBackend
// and referenced the head and base manifests with these artifact digests. The switch of backend commits
// only while all of it still holds.
type SourceRelocationExpectation struct {
	FromBackend string
	ToBackend   string
	HeadDigest  string
	BaseDigest  string
}

// Validate requires two different known backends.
func (e SourceRelocationExpectation) Validate() error {
	known := func(backend string) bool {
		return backend == projectanalysis.SourceBackendLocal || backend == projectanalysis.SourceBackendObject
	}
	if !known(e.FromBackend) || !known(e.ToBackend) || e.FromBackend == e.ToBackend {
		return fmt.Errorf("%w: source relocation needs two different known backends", shared.ErrValidation)
	}
	return nil
}

// HoldsFor reports whether analysis is still what the relocation copied: the same backend and the same
// head and base manifests, compared by their full artifact digests.
func (e SourceRelocationExpectation) HoldsFor(analysis projectanalysis.Analysis) bool {
	return analysis.SourceBackendOrLocal() == e.FromBackend &&
		analysis.SourceManifest.ArtifactDigest() == e.HeadDigest &&
		analysis.Comparison.BaseManifest.ArtifactDigest() == e.BaseDigest
}

// ExpectRelocation captures analysis as it is now, for a move to toBackend.
func ExpectRelocation(analysis projectanalysis.Analysis, toBackend string) SourceRelocationExpectation {
	return SourceRelocationExpectation{
		FromBackend: analysis.SourceBackendOrLocal(), ToBackend: toBackend,
		HeadDigest: analysis.SourceManifest.ArtifactDigest(), BaseDigest: analysis.Comparison.BaseManifest.ArtifactDigest(),
	}
}

// ProjectSourceRelocationStore lists the analyses whose source a backfill must move and switches an
// analysis's backend under compare-and-set, with its audit entry in the same transaction (#1559
// section 3).
type ProjectSourceRelocationStore interface {
	// ListSourceRelocationCandidates scans up to limit of one tenant's analyses after the analysis ID
	// afterID, in the store's ID order, and returns those whose source is available and whose head
	// manifest is stored in the local backend. A candidate whose stored row cannot be decoded is returned
	// with its ID only, so the caller can report it and move on.
	ListSourceRelocationCandidates(ctx context.Context, tenantID shared.ID, afterID string, limit int) (SourceRelocationPage, error)
	// RelocateSource sets the analysis's source backend to expect.ToBackend and appends audit, both or
	// neither. It returns shared.ErrNotFound when the analysis is gone, ErrSourceAlreadyRelocated when
	// it already names expect.ToBackend with the same manifests, and shared.ErrConflict when any other
	// part of expect no longer holds. A commit whose outcome is unknown returns
	// ErrProjectSourceCommitUncertain.
	RelocateSource(ctx context.Context, tenantID, projectID shared.ID, analysisID string, expect SourceRelocationExpectation, audit AuditEntry) error
}

// ProjectSourceCopier copies one analysis's captured source from the local backend to the object
// backend and verifies every byte it copied by reading it back. It writes exactly the manifests the
// analysis records, so the copy is idempotent: a second call on a complete copy only verifies it.
// retainedFrom is when the source was first retained; the copy expires on that clock, never later.
type ProjectSourceCopier interface {
	CopyToObjects(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest, retainedFrom time.Time) error
	// DiscardCopy removes a copy no analysis references, after the analysis itself was deleted.
	DiscardCopy(ctx context.Context, tenantID, projectID shared.ID, analysisID string) error
}
