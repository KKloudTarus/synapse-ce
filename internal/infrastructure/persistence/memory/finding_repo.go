package memory

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// FindingRepository is an in-memory finding store (dev/tests), deduped per
// engagement by dedup key. Replaced by Postgres when a DB is configured.
type FindingRepository struct {
	mu                   sync.RWMutex
	data                 map[shared.ID]map[string]finding.Finding // engagementID -> dedupKey -> finding
	projections          map[shared.ID]map[shared.ID]ports.FindingProjectionMode
	vulnerabilityLinks   map[string]time.Time
	vulnerabilityPrimary map[string]shared.ID
	cloudObservations    *CloudObservationStore
}

// NewFindingRepository returns an empty in-memory finding repository.
func NewFindingRepository() *FindingRepository {
	return &FindingRepository{
		data:                 map[shared.ID]map[string]finding.Finding{},
		projections:          map[shared.ID]map[shared.ID]ports.FindingProjectionMode{},
		vulnerabilityLinks:   map[string]time.Time{},
		vulnerabilityPrimary: map[string]shared.ID{},
	}
}

var _ ports.FindingRepository = (*FindingRepository)(nil)
var _ ports.VulnerabilityFindingOccurrenceLinker = (*FindingRepository)(nil)
var _ ports.FindingDedupReader = (*FindingRepository)(nil)
var _ ports.VulnerabilityPrimaryFindingMapper = (*FindingRepository)(nil)

func (r *FindingRepository) CheckVulnerabilityPrimaryFinding(_ context.Context, tenantID, engagementID shared.ID, inventoryScope, advisoryID string) error {
	if tenantID.IsZero() || engagementID.IsZero() || strings.TrimSpace(inventoryScope) == "" || strings.TrimSpace(advisoryID) == "" {
		return fmt.Errorf("%w: vulnerability primary finding identity is invalid", shared.ErrValidation)
	}
	return nil
}

func (r *FindingRepository) MapVulnerabilityPrimaryFinding(ctx context.Context, tenantID, engagementID shared.ID, inventoryScope, advisoryID string, findingID shared.ID, at time.Time) error {
	if err := r.CheckVulnerabilityPrimaryFinding(ctx, tenantID, engagementID, inventoryScope, advisoryID); err != nil {
		return err
	}
	if findingID.IsZero() || at.IsZero() {
		return fmt.Errorf("%w: vulnerability primary finding mapping is invalid", shared.ErrValidation)
	}
	key := strings.Join([]string{tenantID.String(), engagementID.String(), inventoryScope, advisoryID}, "\x00")
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing := r.vulnerabilityPrimary[key]; !existing.IsZero() && existing != findingID {
		return fmt.Errorf("%w: vulnerability primary finding is already mapped", shared.ErrConflict)
	}
	r.vulnerabilityPrimary[key] = findingID
	return nil
}

func (r *FindingRepository) LinkVulnerabilityFindingOccurrence(_ context.Context, tenantID, engagementID, findingID, occurrenceID shared.ID, at time.Time) error {
	if tenantID.IsZero() || engagementID.IsZero() || findingID.IsZero() || occurrenceID.IsZero() || at.IsZero() {
		return fmt.Errorf("%w: vulnerability finding occurrence link is invalid", shared.ErrValidation)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.vulnerabilityLinks[strings.Join([]string{tenantID.String(), engagementID.String(), findingID.String(), occurrenceID.String()}, "\x00")] = at.UTC()
	return nil
}

// ClaimFindingProjection atomically selects the CapSAST projection mode for a judgment.
func (r *FindingRepository) SetCloudObservationStore(store *CloudObservationStore) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cloudObservations = store
}

func (r *FindingRepository) ClaimFindingProjection(_ context.Context, _ shared.ID, engagementID, judgmentID shared.ID, mode ports.FindingProjectionMode) error {
	if mode != ports.FindingProjectionSAST && mode != ports.FindingProjectionDAST {
		return fmt.Errorf("%w: unknown finding projection mode %q", shared.ErrValidation, mode)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	byJudgment := r.projections[engagementID]
	if byJudgment == nil {
		byJudgment = map[shared.ID]ports.FindingProjectionMode{}
		r.projections[engagementID] = byJudgment
	}
	if existing, ok := byJudgment[judgmentID]; ok && existing != mode {
		return fmt.Errorf("judgment %s already claimed for %s: %w", judgmentID, existing, shared.ErrConflict)
	}
	byJudgment[judgmentID] = mode
	return nil
}

// Upsert inserts or updates findings, deduped by (engagement, dedup key). On
// update it preserves the existing triage status + created timestamp.
func (r *FindingRepository) Upsert(ctx context.Context, findings []finding.Finding) error {
	if err := validateFindingBatch(findings); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Preserve only the records this call can change. The in-memory transaction
	// runner serializes transactions, so restoring these pre-images on a later
	// audit/outbox failure gives the same all-or-nothing behavior as Postgres.
	// Capture before the first mutation: a batch can contain the same dedup key.
	before := make(map[shared.ID]map[string]*finding.Finding)
	for _, candidate := range findings {
		key := candidate.DedupKey
		if key == "" {
			key = candidate.ID.String()
		}
		if _, seen := before[candidate.EngagementID]; !seen {
			before[candidate.EngagementID] = map[string]*finding.Finding{}
		}
		if _, seen := before[candidate.EngagementID][key]; seen {
			continue
		}
		if stored, ok := r.data[candidate.EngagementID][key]; ok {
			copy := cloneFinding(stored)
			before[candidate.EngagementID][key] = &copy
		} else {
			before[candidate.EngagementID][key] = nil
		}
	}
	registerTenantRollback(ctx, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for engagementID, records := range before {
			byKey := r.data[engagementID]
			for key, previous := range records {
				if previous == nil {
					delete(byKey, key)
					continue
				}
				byKey[key] = cloneFinding(*previous)
			}
			if len(byKey) == 0 {
				delete(r.data, engagementID)
			}
		}
	})
	for _, f := range findings {
		f = cloneFinding(f)
		byKey := r.data[f.EngagementID]
		if byKey == nil {
			byKey = map[string]finding.Finding{}
			r.data[f.EngagementID] = byKey
		}
		key := f.DedupKey
		if key == "" {
			key = f.ID.String()
		}
		if existing, ok := byKey[key]; ok {
			// DirectBumps (the D3.8 upgrade path) is computed only by the SCA scan from the dependency
			// graph; a producer that does not carry it (e.g. the continuous vulnerability projection) must
			// not clear a previously-computed path. Preserve it on an empty incoming, before change
			// detection so the preserve does not itself register as a machine change.
			if len(f.DirectBumps) == 0 {
				f.DirectBumps = existing.DirectBumps
			}
			if f.SourceLocation == nil {
				f.SourceLocation = existing.SourceLocation
			}
			// PublicExploit (D1.3) is OR-merged (monotonic any-true, mirroring the domain's any-source-KEV
			// merge and the postgres OR): a producer that does not compute it must not clear a stored true.
			f.PublicExploit = f.PublicExploit || existing.PublicExploit
			// EPSSPercentile (D1.3) is raise-only (max), mirroring the domain's highest-EPSS merge and the
			// postgres GREATEST: a producer with no EPSS enrichment must not lower a stored rank.
			if existing.EPSSPercentile > f.EPSSPercentile {
				f.EPSSPercentile = existing.EPSSPercentile
			}
			machineChanged := findingMachineProjectionChanged(existing, f)
			f.ID = existing.ID
			f.Status = existing.Status // preserve triage
			f.Assignee = existing.Assignee
			f.AssigneeUserID = existing.AssigneeUserID
			f.Audit.CreatedAt = existing.Audit.CreatedAt
			f.PagerEpisode = existing.PagerEpisode
			f.Version = existing.Version
			if machineChanged {
				f.Version++
			}
			f.EvidenceScore = existing.EvidenceScore // moves only via SetEvidenceScore; a re-upsert never changes it – mirrors the postgres ON CONFLICT set
			f.Priority = existing.Priority           // preserve promoted priority; PromotionStore.Apply is the only path that moves it
		} else {
			if f.Version <= 0 {
				f.Version = 1
			}
			f.PagerEpisode = 1
		}
		byKey[key] = cloneFinding(f)
	}
	return nil
}

func findingMachineProjectionChanged(existing, incoming finding.Finding) bool {
	return existing.Title != incoming.Title ||
		existing.Description != incoming.Description ||
		existing.Severity != incoming.Severity ||
		existing.CVSSVector != incoming.CVSSVector ||
		existing.KEV != incoming.KEV ||
		existing.RiskScore != incoming.RiskScore ||
		!slices.Equal(existing.Sources, incoming.Sources) ||
		existing.Confidence != incoming.Confidence ||
		existing.Class != incoming.Class ||
		existing.Scope != incoming.Scope ||
		existing.Reachability != incoming.Reachability ||
		existing.Impact != incoming.Impact ||
		existing.Kind != incoming.Kind ||
		existing.ClassReachability != incoming.ClassReachability ||
		existing.RuleKey != incoming.RuleKey ||
		existing.AdvisoryID != incoming.AdvisoryID ||
		existing.OccurrenceID != incoming.OccurrenceID ||
		existing.ComponentFingerprint != incoming.ComponentFingerprint ||
		existing.FixedVersion != incoming.FixedVersion ||
		existing.PublicExploit != incoming.PublicExploit ||
		existing.EPSSPercentile != incoming.EPSSPercentile ||
		!slices.Equal(existing.DirectBumps, incoming.DirectBumps) ||
		existing.DetectionState != incoming.DetectionState ||
		existing.RiskAssessmentID != incoming.RiskAssessmentID ||
		!finding.EqualDataFlowTrace(existing.DataFlow, incoming.DataFlow) ||
		!finding.EqualSourceLocation(existing.SourceLocation, incoming.SourceLocation) ||
		!sameFindingTime(existing.EvaluatedAt, incoming.EvaluatedAt)
}

func cloneFinding(in finding.Finding) finding.Finding {
	out := in
	out.Sources = append([]string(nil), in.Sources...)
	out.DirectBumps = append([]string(nil), in.DirectBumps...)
	if in.SourceLocation != nil {
		location := cloneFindingSourceLocation(*in.SourceLocation)
		out.SourceLocation = &location
	}
	out.DataFlow = finding.CloneDataFlowTrace(in.DataFlow)
	if in.EvaluatedAt != nil {
		value := *in.EvaluatedAt
		out.EvaluatedAt = &value
	}
	return out
}

func cloneFindingSourceLocation(in finding.SourceLocation) finding.SourceLocation {
	out := in
	if in.StartColumn != nil {
		value := *in.StartColumn
		out.StartColumn = &value
	}
	if in.EndColumn != nil {
		value := *in.EndColumn
		out.EndColumn = &value
	}
	return out
}

func sameFindingTime(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}

// UpdateStatus sets a finding's triage status with optimistic concurrency
// (expectedVersion must match the stored version), bumping the version. Returns
// shared.ErrConflict on a version mismatch, shared.ErrNotFound if absent.
func (r *FindingRepository) UpdateStatus(ctx context.Context, engagementID, findingID shared.ID, status finding.Status, expectedVersion int) (finding.Finding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, f := range r.data[engagementID] {
		if f.ID == findingID {
			if f.Version != expectedVersion {
				return finding.Finding{}, fmt.Errorf("finding %s changed since you loaded it: %w", findingID, shared.ErrConflict)
			}
			before := cloneFinding(f)
			if f.PagerEpisode <= 0 {
				f.PagerEpisode = 1
			}
			if f.Status.PagerTerminal() && !status.PagerTerminal() {
				f.PagerEpisode++
			}
			f.Status = status
			f.Version++
			r.data[engagementID][key] = cloneFinding(f)
			registerTenantRollback(ctx, func() {
				r.mu.Lock()
				defer r.mu.Unlock()
				if byKey := r.data[engagementID]; byKey != nil {
					byKey[key] = cloneFinding(before)
				}
			})
			return cloneFinding(f), nil
		}
	}
	return finding.Finding{}, fmt.Errorf("finding %s: %w", findingID, shared.ErrNotFound)
}

// SetAssignee sets a finding's assignee with the same optimistic-concurrency guard.
func (r *FindingRepository) SetAssignee(_ context.Context, engagementID, findingID shared.ID, assignee string, expectedVersion int) (finding.Finding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, f := range r.data[engagementID] {
		if f.ID == findingID {
			if f.Version != expectedVersion {
				return finding.Finding{}, fmt.Errorf("finding %s changed since you loaded it: %w", findingID, shared.ErrConflict)
			}
			f.Assignee = assignee
			f.AssigneeUserID = "" // memory adapter cannot infer identity from a label
			f.Version++
			r.data[engagementID][key] = cloneFinding(f)
			return cloneFinding(f), nil
		}
	}
	return finding.Finding{}, fmt.Errorf("finding %s: %w", findingID, shared.ErrNotFound)
}

// GetByEngagementAndID loads a single finding by engagement and finding ID.
func (r *FindingRepository) GetByEngagementAndID(_ context.Context, engagementID, findingID shared.ID) (finding.Finding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, f := range r.data[engagementID] {
		if f.ID == findingID {
			return cloneFinding(f), nil
		}
	}
	return finding.Finding{}, fmt.Errorf("finding %s in engagement %s: %w", findingID, engagementID, shared.ErrNotFound)
}

// GetByEngagementAndDedupKey resolves the canonical repository key directly.
func (r *FindingRepository) GetByEngagementAndDedupKey(_ context.Context, engagementID shared.ID, dedupKey string) (finding.Finding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.data[engagementID][dedupKey]
	if !ok {
		return finding.Finding{}, fmt.Errorf("finding dedup key in engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	return cloneFinding(f), nil
}

// SetEvidenceScore sets a finding's evidence score with the same optimistic-concurrency
// guard as UpdateStatus (the adversarial-verdict path). Returns
// shared.ErrConflict on a version mismatch, shared.ErrNotFound if absent.
func (r *FindingRepository) SetEvidenceScore(_ context.Context, engagementID, findingID shared.ID, score, expectedVersion int) (finding.Finding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, f := range r.data[engagementID] {
		if f.ID == findingID {
			if f.Version != expectedVersion {
				return finding.Finding{}, fmt.Errorf("finding %s changed since you loaded it: %w", findingID, shared.ErrConflict)
			}
			f.EvidenceScore = score
			f.Version++
			r.data[engagementID][key] = cloneFinding(f)
			return cloneFinding(f), nil
		}
	}
	return finding.Finding{}, fmt.Errorf("finding %s: %w", findingID, shared.ErrNotFound)
}

// setPriorityInternal sets a finding's priority and increments its version. It
// is package-private: only PromotionStore.Apply calls it after its own lock
// acquisition and priority/version verification. The caller MUST hold
// PromotionStore.mu; this method acquires FindingRepository.mu (lock ordering:
// PromotionStore.mu before FindingRepository.mu).
func (r *FindingRepository) setPriorityInternal(engagementID, findingID shared.ID, priority, expectedVersion int) (finding.Finding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, f := range r.data[engagementID] {
		if f.ID == findingID {
			if f.Version != expectedVersion {
				return finding.Finding{}, fmt.Errorf("finding %s changed since you loaded it: %w", findingID, shared.ErrConflict)
			}
			f.Priority = priority
			f.Version++
			r.data[engagementID][key] = cloneFinding(f)
			return cloneFinding(f), nil
		}
	}
	return finding.Finding{}, fmt.Errorf("finding %s: %w", findingID, shared.ErrNotFound)
}

// ListByEngagement returns the engagement's findings, highest risk first (KEV -> EPSS x CVSS).
// SummarizeVulnerabilitiesByEngagements counts open SCA vulnerability findings per engagement.
func (r *FindingRepository) SummarizeVulnerabilitiesByEngagements(_ context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	return r.summarizeByEngagements(engagementIDs, true), nil
}

// SummarizeOpenFindingsByEngagements counts open findings of every kind per engagement.
func (r *FindingRepository) SummarizeOpenFindingsByEngagements(_ context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	return r.summarizeByEngagements(engagementIDs, false), nil
}

// summarizeByEngagements mirrors the Postgres GROUP BY: false positives, remediated findings and
// licence records are not counted; scaOnly further restricts to SCA vulnerability findings.
func (r *FindingRepository) summarizeByEngagements(engagementIDs []shared.ID, scaOnly bool) map[shared.ID]ports.VulnerabilitySummary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[shared.ID]ports.VulnerabilitySummary, len(engagementIDs))
	for _, id := range engagementIDs {
		var sum ports.VulnerabilitySummary
		for _, f := range r.data[id] {
			if f.Status == finding.StatusFalsePos || f.Status == finding.StatusRemediated || strings.HasPrefix(f.DedupKey, "license:") {
				continue
			}
			if scaOnly && f.Kind != "" && f.Kind != finding.KindSCA {
				continue
			}
			sum.Add(f.Severity, strings.TrimSpace(f.FixedVersion) != "", f.KEV)
		}
		out[id] = sum
	}
	return out
}

func (r *FindingRepository) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error) {
	r.mu.RLock()
	byKey := r.data[engagementID]
	observationStore := r.cloudObservations
	candidates := make([]finding.Finding, 0, len(byKey))
	for _, f := range byKey {
		candidates = append(candidates, cloneFinding(f))
	}
	r.mu.RUnlock()
	tenantID, _ := shared.TenantFrom(ctx)
	out := make([]finding.Finding, 0, len(candidates))
	for _, f := range candidates {
		if f.Kind == finding.KindCloudPosture && (observationStore == nil || tenantID.IsZero() || !observationStore.FindingActive(tenantID, engagementID, f.ID)) {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if ra, rb := shared.SeverityRank(a.Severity), shared.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		if a.DedupKey != b.DedupKey {
			return a.DedupKey < b.DedupKey
		}
		return a.ID < b.ID
	})
	return out, nil
}

// ListPublishableByEngagement returns only the engagement's findings that clear the
// evidence gate, reusing the single domain rule finding.Publishable.
func (r *FindingRepository) ListPublishableByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error) {
	all, err := r.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	return finding.Publishable(all), nil
}

// validateFindingBatch asserts domain persistence invariants for a batch before
// writing. An atomic failure prevents partial writes.
func validateFindingBatch(findings []finding.Finding) error {
	for _, f := range findings {
		if err := f.ValidatePersistence(); err != nil {
			return fmt.Errorf("finding %s (kind %s): %w", f.DedupKey, f.Kind, err)
		}
		if f.DataFlow != nil {
			if err := f.DataFlow.Validate(); err != nil {
				return fmt.Errorf("finding %s data flow: %w", f.DedupKey, err)
			}
		}
	}
	return nil
}
