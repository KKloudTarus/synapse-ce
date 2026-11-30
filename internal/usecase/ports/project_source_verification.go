package ports

import (
	"context"
	"errors"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ProjectSourceRetireLostAuditAction records an operator retiring the source of one analysis whose local
// capture is lost: the analysis keeps its manifests and findings and its source reads as not retained.
const ProjectSourceRetireLostAuditAction = "project.source.retire_lost"

// ErrSourceAlreadyRetired reports that the analysis's source is already unavailable with the same head
// and base manifests: an earlier retirement, or a capture that never retained source.
var ErrSourceAlreadyRetired = errors.New("project source already unavailable")

// SourceObjectCheck is what reading one analysis's captured source back from the object store found.
// Checked counts the available files read back. Missing counts manifests and blobs that are absent;
// Mismatched counts those present but different from what the analysis records.
type SourceObjectCheck struct {
	Checked    int `json:"checked"`
	Missing    int `json:"missing"`
	Mismatched int `json:"mismatched"`
}

// OK reports whether every object the analysis references was read back intact.
func (c SourceObjectCheck) OK() bool { return c.Missing == 0 && c.Mismatched == 0 }

// ProjectSourceObjectVerifier reads one analysis's captured source back from the object store, the way the
// API serves it: the stored manifest of each side that lists an available file must hold the entry the
// analysis records for that file, and its blob must match that entry's digest and size. A transient read
// failure is an error, not a finding.
type ProjectSourceObjectVerifier interface {
	VerifyObjects(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest) (SourceObjectCheck, error)
}

// ProjectSourceLocalChecker reads one analysis's local capture without changing it. It returns nil when
// every available file of head and base reads back with its recorded digest and size,
// projectanalysis.ErrSourceNotRetained when the capture is gone, projectanalysis.ErrSourceIntegrity when a
// blob is missing or differs, and projectanalysis.ErrSourceTransient when the storage could not be read.
type ProjectSourceLocalChecker interface {
	CheckLocal(ctx context.Context, tenantID, projectID shared.ID, analysisID string, head, base projectanalysis.SourceManifest) error
}

// SourceRetirementExpectation is what a retirement checked before it changed anything: the analysis
// belonged to ProjectID, named the local backend, had its source available, and referenced head and
// base manifests with these artifact digests.
type SourceRetirementExpectation struct {
	ProjectID  string
	HeadDigest string
	BaseDigest string
}

// ExpectRetirement captures analysis as it is now.
func ExpectRetirement(analysis projectanalysis.Analysis) SourceRetirementExpectation {
	return SourceRetirementExpectation{
		ProjectID:  analysis.ProjectID,
		HeadDigest: analysis.SourceManifest.ArtifactDigest(),
		BaseDigest: analysis.Comparison.BaseManifest.ArtifactDigest(),
	}
}

// SameCapture reports whether analysis still references the manifests the expectation names, in the same
// project, whatever its availability.
func (e SourceRetirementExpectation) SameCapture(analysis projectanalysis.Analysis) bool {
	return analysis.ProjectID == e.ProjectID &&
		analysis.SourceManifest.ArtifactDigest() == e.HeadDigest &&
		analysis.Comparison.BaseManifest.ArtifactDigest() == e.BaseDigest
}

// HoldsFor reports whether analysis is still what the retirement checked: the same capture, on the local
// backend, with its source available.
func (e SourceRetirementExpectation) HoldsFor(analysis projectanalysis.Analysis) bool {
	return e.SameCapture(analysis) &&
		analysis.SourceBackendOrLocal() == projectanalysis.SourceBackendLocal &&
		analysis.Capabilities.Source.Available
}

// ProjectSourceVerificationStore lists the analyses whose captured source the object store holds, for a
// read-back after a restore.
type ProjectSourceVerificationStore interface {
	// ListSourceObjectAnalyses scans up to limit of one tenant's analyses after afterID, in the store's ID
	// order, and returns those whose source is available and stored in the object backend. Paging and
	// undecodable rows work as in ListSourceRelocationCandidates.
	ListSourceObjectAnalyses(ctx context.Context, tenantID shared.ID, afterID string, limit int) (SourceRelocationPage, error)
}

// ProjectSourceRetirementStore reads one analysis's source fields and retires its source.
type ProjectSourceRetirementStore interface {
	// GetSourceAnalysis returns the source fields of one of the tenant's analyses, or shared.ErrNotFound.
	GetSourceAnalysis(ctx context.Context, tenantID shared.ID, analysisID string) (projectanalysis.Analysis, error)
	// RetireLostSource marks the analysis's source and highlighting capabilities unavailable with the
	// not_retained reason and appends audit, both or neither, while expect holds. It changes nothing else
	// and deletes no bytes. It returns shared.ErrNotFound when the analysis is gone,
	// ErrSourceAlreadyRetired when its source is already unavailable with the same manifests,
	// shared.ErrConflict when any other part of expect no longer holds, and
	// ErrProjectSourceCommitUncertain when the commit's outcome is unknown.
	RetireLostSource(ctx context.Context, tenantID shared.ID, analysisID string, expect SourceRetirementExpectation, audit AuditEntry) error
}
