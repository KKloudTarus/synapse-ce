// Package projectuc implements project application logic.
package projectuc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcestore"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/aftercommit"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	hotspotsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/hotspots"
	issuesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports/projectlist"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	qualityprofilesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualityprofiles"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type Service struct {
	repo                             ports.ProjectRepository
	engagements                      ports.EngagementRepository
	clock                            ports.Clock
	ids                              ports.IDGenerator
	audit                            ports.AuditLogger
	scanner                          *scauc.Service
	jobs                             ports.ScanJobStore
	archives                         ports.ProjectArchiveStore
	sourceArtifacts                  ports.ProjectSourceArtifactStore
	sourceReaders                    sourcestore.Readers
	analyses                         ports.ProjectAnalysisStore
	hotspots                         ports.ProjectHotspotStore
	issues                           ports.ProjectIssueStore
	ruleCatalog                      ports.RuleCatalog
	findings                         ports.FindingRepository
	evidence                         ports.EvidenceStore
	gates                            *qualitygatesuc.Service
	gateMutator                      ports.QualityGateMutator
	profiles                         *qualityprofilesuc.Service
	decorator                        ports.PRDecorator
	bitbucketCommits                 ports.BitbucketCommitResolver
	allowLocalSource                 bool
	projectAnalysisCompletionTimeout time.Duration
	shortLivedBranchKeep             int
	cursorSecret                     []byte
}

func NewService(repo ports.ProjectRepository, engagements ports.EngagementRepository, clock ports.Clock, ids ports.IDGenerator, audit ports.AuditLogger, allowLocalSource bool) *Service {
	return &Service{repo: repo, engagements: engagements, clock: clock, ids: ids, audit: audit, allowLocalSource: allowLocalSource}
}

func (s *Service) SetScanner(scanner *scauc.Service) { s.scanner = scanner }

func (s *Service) SetBitbucketCommitResolver(resolver ports.BitbucketCommitResolver) {
	s.bitbucketCommits = resolver
}

// SetScanJobs lets an imported analysis leave a scan-job record behind, so the project's analysis
// status and its job history show the CI run the same way they show a server run.
func (s *Service) SetScanJobs(jobs ports.ScanJobStore)             { s.jobs = jobs }
func (s *Service) SetArchiveStore(store ports.ProjectArchiveStore) { s.archives = store }

// SetSourceArtifactStore sets the store new captures are written to, and registers it as the reader of
// its backend.
func (s *Service) SetSourceArtifactStore(store ports.ProjectSourceArtifactStore) {
	s.sourceArtifacts = store
	s.AddSourceArtifactReader(store)
}

// AddSourceArtifactReader registers a store that serves captures already held in its backend, so source
// written before a writer moved to another backend stays readable (#1559 section 3).
func (s *Service) AddSourceArtifactReader(store ports.ProjectSourceArtifactStore) {
	if s.sourceReaders == nil {
		s.sourceReaders = sourcestore.Readers{}
	}
	s.sourceReaders.Add(store)
}

// sourceReader returns the store that holds an analysis's source: the backend the analysis records, with
// no fallback to another one, since bytes absent from the recorded backend are not elsewhere by design.
func (s *Service) sourceReader(analysis projectanalysis.Analysis) ports.ProjectSourceArtifactStore {
	return s.sourceReaders.For(analysis)
}
func (s *Service) SetAnalysisStore(store ports.ProjectAnalysisStore) { s.analyses = store }

// SetEvidenceStore supplies the read the overview uses to tell an operator, before they click
// Delete, that this project cannot be deleted. Optional: without it the overview reports nothing
// and the delete still refuses with the same reason, just later.
func (s *Service) SetEvidenceStore(store ports.EvidenceStore) { s.evidence = store }
func (s *Service) SetProjectAnalysisCompletionTimeout(timeout time.Duration) {
	if timeout > 0 {
		s.projectAnalysisCompletionTimeout = timeout
	}
}
func (s *Service) SetHotspotStore(store ports.ProjectHotspotStore)        { s.hotspots = store }
func (s *Service) SetIssueStore(store ports.ProjectIssueStore)            { s.issues = store }
func (s *Service) SetRuleCatalog(catalog ports.RuleCatalog)               { s.ruleCatalog = catalog }
func (s *Service) SetQualityProfiles(profiles *qualityprofilesuc.Service) { s.profiles = profiles }
func (s *Service) SetFindingRepository(repo ports.FindingRepository)      { s.findings = repo }
func (s *Service) SetQualityGates(gates *qualitygatesuc.Service)          { s.gates = gates }
func (s *Service) SetQualityGateMutator(mutator ports.QualityGateMutator) { s.gateMutator = mutator }
func (s *Service) SetPRDecorator(decorator ports.PRDecorator)             { s.decorator = decorator }

// SetShortLivedBranchKeep sets how many of the newest analyses to keep on a short-lived (feature/PR)
// branch; older ones are pruned after each new analysis. A value < 1 disables pruning (keep all).
func (s *Service) SetShortLivedBranchKeep(keep int) { s.shortLivedBranchKeep = keep }

func (s *Service) completionTimeout() time.Duration {
	if s.projectAnalysisCompletionTimeout > 0 {
		return s.projectAnalysisCompletionTimeout
	}
	return time.Minute
}

// ValidateCursorSecret returns an error when key is nil or shorter than 32 bytes.
func ValidateCursorSecret(key []byte) error {
	if len(key) < 32 {
		return fmt.Errorf("measure cursor secret must be at least 32 bytes, got %d", len(key))
	}
	return nil
}

// SetCursorSecret injects the HMAC signing key for pagination cursors.
// Returns an error when the key is absent or shorter than 32 bytes.
// The byte slice is copied so later caller mutation cannot alter the service key.
func (s *Service) SetCursorSecret(secret []byte) error {
	if err := ValidateCursorSecret(secret); err != nil {
		return err
	}
	copied := make([]byte, len(secret))
	copy(copied, secret)
	s.cursorSecret = copied
	return nil
}

type ruleResolver struct {
	catalog ports.RuleCatalog
	ctx     context.Context
}

func (r *ruleResolver) Get(key rule.Key) (rule.Rule, error) {
	return r.catalog.Get(r.ctx, key)
}

func (s *Service) CreateFromArchive(ctx context.Context, in CreateInput, filename string, src io.Reader) (*project.Project, error) {
	if err := requireActor(in.CreatedBy); err != nil {
		return nil, err
	}
	if s.archives == nil {
		return nil, fmt.Errorf("%w: project archive uploads are not configured", shared.ErrValidation)
	}
	id := s.ids.NewID()
	path, err := s.archives.Save(ctx, in.TenantID, id, filename, src)
	if err != nil {
		return nil, err
	}
	in.SourceBinding = project.SourceBinding{Kind: project.SourceArchive, Value: path}
	p, err := s.create(ctx, in, id)
	if err != nil {
		_ = s.archives.Delete(ctx, in.TenantID, id)
	}
	return p, err
}

type CreateInput struct {
	TenantID             shared.ID
	CreatedBy            string
	Name                 string
	Key                  string
	SourceBinding        project.SourceBinding
	DefaultProfileByLang map[string]string
	GateID               string
}

// ownArchive refuses an archive binding that does not name this project's own upload. The archive
// store writes <dir>/<projectID><ext>; the acquisition floor confines the directory. Before #1701,
// Create accepted any archive path, so a binding stored then may name another project's upload, and
// only its file name tells the two apart.
func ownArchive(p *project.Project) error {
	if p.SourceBinding.Kind != project.SourceArchive {
		return nil
	}
	base := filepath.Base(p.SourceBinding.Value)
	for _, ext := range []string{".zip", ".tgz", ".tar.gz"} {
		if base == p.ID.String()+ext {
			return nil
		}
	}
	return fmt.Errorf("%w: this project's archive source does not name its own upload; upload the archive again", shared.ErrValidation)
}

// Create registers a project from a caller-supplied source binding. An archive binding is refused:
// its value is a path on the server's disk, and the only archives the server may acquire are the ones
// it stored itself through CreateFromArchive. Accepting one here let a tenant point a project at any
// readable file on the host, including another tenant's uploaded archive (#1701).
func (s *Service) Create(ctx context.Context, in CreateInput) (*project.Project, error) {
	// project.New trims the kind, so compare the trimmed value: " archive" is stored as "archive".
	if strings.TrimSpace(in.SourceBinding.Kind) == project.SourceArchive {
		return nil, fmt.Errorf("%w: archive project sources are created by uploading the archive, not by naming a path", shared.ErrValidation)
	}
	return s.create(ctx, in, s.ids.NewID())
}

func (s *Service) create(ctx context.Context, in CreateInput, id shared.ID) (*project.Project, error) {
	if err := requireActor(in.CreatedBy); err != nil {
		return nil, err
	}
	if s.engagements == nil {
		return nil, fmt.Errorf("%w: project analysis context repository is required", shared.ErrValidation)
	}
	in.SourceBinding.Kind = strings.TrimSpace(in.SourceBinding.Kind)
	if in.SourceBinding.Kind == project.SourceLocal && !s.allowLocalSource {
		return nil, fmt.Errorf("%w: local project sources are only available in development", shared.ErrValidation)
	}
	if in.SourceBinding.Kind == project.SourceLocal || in.SourceBinding.Kind == project.SourceArchive {
		if abs, err := filepath.Abs(in.SourceBinding.Value); err == nil {
			in.SourceBinding.Value = abs
		}
	}
	now := s.clock.Now()
	p, err := project.New(id, in.TenantID, in.Name, in.Key, in.SourceBinding, in.DefaultProfileByLang, in.GateID, now)
	if err != nil {
		return nil, err
	}
	p.Audit.CreatedBy, p.Audit.UpdatedBy = in.CreatedBy, in.CreatedBy
	if _, builtIn := qualitygate.Resolve(p.GateID); p.GateID != "" && !builtIn {
		if s.gateMutator == nil {
			return nil, fmt.Errorf("%w: quality gate mutations are not configured", shared.ErrValidation)
		}
		err = s.gateMutator.CreateProjectWithGate(ctx, p)
	} else {
		err = s.repo.Create(ctx, p)
	}
	if err != nil {
		return nil, fmt.Errorf("persist project: %w", err)
	}
	analysis, err := engagement.New(s.ids.NewID(), p.TenantID, p.Name+" analysis", "", now)
	if err == nil {
		analysis.ProjectID = p.ID
		analysis.Audit.CreatedBy, analysis.Audit.UpdatedBy = in.CreatedBy, in.CreatedBy
		err = analysis.SetScope([]engagement.Target{{Kind: engagement.TargetRepo, Value: p.SourceBinding.Value}}, nil, now)
	}
	if err == nil {
		err = s.engagements.Create(ctx, analysis)
	}
	if err != nil {
		_ = s.repo.DeleteByKey(ctx, p.TenantID, p.Key)
		return nil, fmt.Errorf("persist project analysis context: %w", err)
	}
	if err := s.audit.Record(ctx, ports.AuditEntry{Actor: in.CreatedBy, Action: "project.create", Target: p.ID.String(), Metadata: map[string]string{"project": p.Key}, At: now}); err != nil {
		return nil, fmt.Errorf("audit project.create: %w", err)
	}
	return p, nil
}

func (s *Service) List(ctx context.Context, tenantID shared.ID) ([]*project.Project, error) {
	list, err := s.repo.List(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	return list, nil
}

// ProjectSummary combines a Project with its latest decision record and active job.
type ProjectSummary struct {
	Project        *project.Project
	LatestAnalysis *projectanalysis.Analysis
	// IssueTypes counts the stored issues of LatestAnalysis by type. It is nil when they are not all stored,
	// such as for an analysis older than issue tracking.
	IssueTypes map[rule.Type]int
	LatestJob  *ports.ScanJob
}

// completeIssueTypes returns the counts when they cover every issue of the analysis, and nil otherwise.
func completeIssueTypes(types map[rule.Type]int, total int) map[rule.Type]int {
	stored := 0
	for _, n := range types {
		stored += n
	}
	if stored != total {
		return nil
	}
	if types == nil {
		return map[rule.Type]int{}
	}
	return types
}

// ListSummaries serves the unpaginated Project portfolio without browser-side N+1 requests.
// add cursor pagination plus server-side filters when returning a tenant's full searchable portfolio becomes materially expensive.
func (s *Service) ListSummaries(ctx context.Context, tenantID shared.ID) ([]ProjectSummary, error) {
	projects, err := s.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	projectIDs := make([]shared.ID, len(projects))
	for i, p := range projects {
		projectIDs[i] = p.ID
	}
	latest := map[shared.ID]projectanalysis.Analysis{}
	if s.analyses != nil {
		read := s.analyses.LatestForProjects
		if summaries, ok := s.analyses.(projectlist.Summaries); ok {
			read = summaries.LatestProjectSummaries
		}
		latest, err = read(ctx, tenantID, projectIDs)
		if err != nil {
			return nil, fmt.Errorf("list latest project analyses: %w", err)
		}
	}
	issueTypes := map[shared.ID]map[rule.Type]int{}
	if s.issues != nil {
		issueTypes, err = s.issues.CountIssuesByType(ctx, tenantID, latest)
		if err != nil {
			return nil, fmt.Errorf("count latest project issues: %w", err)
		}
	}
	contexts := map[shared.ID]*engagement.Engagement{}
	if s.scanner != nil && s.engagements != nil {
		contexts, err = s.engagements.ProjectContexts(ctx, tenantID, projectIDs)
		if err != nil {
			return nil, fmt.Errorf("list project analysis contexts: %w", err)
		}
	}
	engagementIDs := make([]shared.ID, 0, len(contexts))
	for _, context := range contexts {
		engagementIDs = append(engagementIDs, context.ID)
	}
	jobs := map[shared.ID]ports.ScanJob{}
	if s.jobs != nil {
		jobs, err = s.jobs.LatestProjectAnalysisForEngagements(ctx, engagementIDs)
		if err != nil {
			return nil, fmt.Errorf("list latest project analysis jobs: %w", err)
		}
	}
	out := make([]ProjectSummary, len(projects))
	for i, p := range projects {
		out[i].Project = p
		if analysis, ok := latest[p.ID]; ok {
			out[i].LatestAnalysis = &analysis
			if s.issues != nil {
				out[i].IssueTypes = completeIssueTypes(issueTypes[p.ID], analysis.Issues.Total)
			}
		}
		if context := contexts[p.ID]; context != nil {
			if job, ok := jobs[context.ID]; ok {
				out[i].LatestJob = &job
			}
		}
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, tenantID shared.ID, key string) (*project.Project, error) {
	p, err := s.repo.GetByKey(ctx, tenantID, strings.TrimSpace(key))
	if err != nil {
		return nil, fmt.Errorf("get project: %w", err)
	}
	return p, nil
}

func (s *Service) analysisContext(ctx context.Context, tenantID shared.ID, key string) (*project.Project, *engagement.Engagement, error) {
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, nil, err
	}
	e, err := s.engagements.GetByProjectID(ctx, tenantID, p.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("get project analysis context: %w", err)
	}
	return p, e, nil
}

// SourceContext resolves the server-owned Project analysis context for callers
// that operate on Project source findings without exposing that context through
// a public Project route.
type SourceContext struct {
	Project *project.Project
	Context *engagement.Engagement
}

func (s *Service) SourceContext(ctx context.Context, tenantID shared.ID, key string) (SourceContext, error) {
	p, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return SourceContext{}, err
	}
	return SourceContext{Project: p, Context: e}, nil
}

// StartSourceScan queues a vulnerabilities-only scan of one canonical child of
// a local Project source. Root and Project identity are server-owned and will
// be revalidated by the worker before it reads the filesystem.
func (s *Service) StartSourceScan(ctx context.Context, actor string, tenantID shared.ID, key, subdirectory string) (ports.ScanJob, error) {
	if err := requireActor(actor); err != nil {
		return ports.ScanJob{}, err
	}
	if s.scanner == nil {
		return ports.ScanJob{}, fmt.Errorf("%w: project source scans are not configured", shared.ErrValidation)
	}
	p, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return ports.ScanJob{}, err
	}
	if !s.allowLocalSource || p.SourceBinding.Kind != project.SourceLocal {
		return ports.ScanJob{}, fmt.Errorf("%w: project source scans require an enabled local source", shared.ErrValidation)
	}
	relative, err := canonicalProjectSubdirectory(subdirectory)
	if err != nil {
		return ports.ScanJob{}, err
	}
	root, err := filepath.Abs(p.SourceBinding.Value)
	if err != nil {
		return ports.ScanJob{}, fmt.Errorf("resolve project source root: %w", err)
	}
	request := ports.AcquireRequest{
		Kind: project.SourceLocal, Value: filepath.Join(root, relative),
		ProjectSource: &ports.ProjectSourceSelection{ProjectID: p.ID, Root: root, Subdirectory: relative},
	}
	return s.scanner.StartQueuedScanWithOptions(ctx, actor, e.ID, request, scauc.ScanOptions{Mode: scauc.ScanModeVulnerabilities})
}

// SourceScanJob returns a bounded source-scan job only when it belongs to the
// resolved Project context and was admitted with the source-scan purpose.
func (s *Service) SourceScanJob(ctx context.Context, tenantID shared.ID, key, jobID string) (ports.ScanJob, error) {
	if s.jobs == nil || strings.TrimSpace(jobID) == "" {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	_, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return ports.ScanJob{}, err
	}
	job, err := s.jobs.GetJob(ctx, jobID)
	if err != nil {
		return ports.ScanJob{}, err
	}
	if job.EngagementID != e.ID.String() || job.Purpose != ports.ScanPurposeProjectSource {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	return job, nil
}

func canonicalProjectSubdirectory(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsRune(raw, 0) || strings.Contains(raw, "\\") || filepath.IsAbs(raw) || strings.HasPrefix(raw, "//") {
		return "", fmt.Errorf("%w: subdirectory must be a non-empty relative path", shared.ErrValidation)
	}
	clean := filepath.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: subdirectory must stay below the project source root", shared.ErrValidation)
	}
	return clean, nil
}

func (s *Service) AssignGate(ctx context.Context, actor string, tenantID shared.ID, key, gateID string) (*project.Project, error) {
	if err := requireActor(actor); err != nil {
		return nil, err
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	if _, err := s.resolveManagedGate(ctx, tenantID, gateID); err != nil {
		return nil, err
	}
	if s.gateMutator == nil {
		return nil, fmt.Errorf("%w: quality gate mutations are not configured", shared.ErrValidation)
	}
	gateID = strings.TrimSpace(gateID)
	if err := s.gateMutator.AssignProjectGate(ctx, tenantID, p.Key, gateID, ports.AuditEntry{Actor: actor, Action: "project.gate.assign", Target: p.ID.String(), Metadata: map[string]string{"project": p.Key, "gate": gateID}, At: s.clock.Now()}); err != nil {
		return nil, fmt.Errorf("assign project quality gate: %w", err)
	}
	p.GateID = gateID
	return p, nil
}

// SetPullRequestDecoration toggles the project's opt-in to forge PR decoration. Decoration stays off
// for every project until this is enabled, so no project performs an outward forge write by default.
func (s *Service) SetPullRequestDecoration(ctx context.Context, actor string, tenantID shared.ID, key string, enabled bool) (*project.Project, error) {
	if err := requireActor(actor); err != nil {
		return nil, err
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	if err := s.repo.SetPullRequestDecoration(ctx, tenantID, p.Key, enabled); err != nil {
		return nil, fmt.Errorf("set project pull-request decoration: %w", err)
	}
	if s.audit != nil {
		action := "project.decoration.disable"
		if enabled {
			action = "project.decoration.enable"
		}
		_ = s.audit.Record(ctx, ports.AuditEntry{Actor: actor, Action: action, Target: p.ID.String(), Metadata: map[string]string{"project": p.Key}, At: s.clock.Now()})
	}
	p.DecoratePullRequests = enabled
	return p, nil
}

// StartGitLabWebhookAnalysis starts a server-owned project scan from authenticated SCM
// metadata. The repository URL always comes from the persisted project binding;
// callers may supply only a source-ref label, an optional server-owned fetch ref,
// and an immutable commit SHA.
func (s *Service) StartGitLabWebhookAnalysis(ctx context.Context, actor string, tenantID, projectID shared.ID, target ports.WebhookScanTarget) (ports.ScanJob, error) {
	if err := requireActor(actor); err != nil {
		return ports.ScanJob{}, err
	}
	if s.scanner == nil {
		return ports.ScanJob{}, fmt.Errorf("%w: project analysis is not configured", shared.ErrValidation)
	}
	p, err := s.repo.GetByID(ctx, tenantID, projectID)
	if err != nil {
		return ports.ScanJob{}, fmt.Errorf("get webhook project: %w", err)
	}
	if p == nil || p.SourceBinding.Kind != project.SourceGit {
		return ports.ScanJob{}, fmt.Errorf("%w: webhook project must use a git source", shared.ErrValidation)
	}
	e, err := s.engagements.GetByProjectID(ctx, tenantID, p.ID)
	if err != nil {
		return ports.ScanJob{}, fmt.Errorf("get webhook project analysis context: %w", err)
	}
	gate, err := s.resolveManagedGate(ctx, tenantID, p.GateID)
	if err != nil {
		return ports.ScanJob{}, err
	}
	request := ports.AcquireRequest{
		Kind:                  project.SourceGit,
		Value:                 p.SourceBinding.Value,
		Ref:                   strings.TrimSpace(target.Ref),
		FetchRef:              strings.TrimSpace(target.FetchRef),
		Commit:                strings.ToLower(strings.TrimSpace(target.SHA)),
		DisableGitCredentials: target.Fork,
	}
	request.BaseRef = strings.TrimSpace(target.BaseRef)
	var ci *projectanalysis.CIContext
	if target.MergeRequestNumber > 0 {
		if request.BaseRef == "" {
			request.BaseRef = p.SourceBinding.DefaultBranch
		}
		ci = &projectanalysis.CIContext{Provider: target.Provider, Branch: request.Ref,
			PullRequest: strconv.FormatInt(target.MergeRequestNumber, 10), TargetBranch: request.BaseRef, HeadSHA: request.Commit}
		if source, err := url.Parse(p.SourceBinding.Value); err == nil {
			ci.RepoSlug = strings.TrimSuffix(strings.Trim(source.Path, "/"), ".git")
		}
		if _, err := ci.Normalize(); err != nil {
			return ports.ScanJob{}, fmt.Errorf("%w: invalid webhook SCM context", shared.ErrValidation)
		}
	} else {
		request.BaseRef = p.SourceBinding.BaseRef
	}
	return s.scanner.StartDurableScanWithOptions(ctx, actor, e.ID, request, scauc.ScanOptions{
		Mode: scauc.ScanModeFull, CodeQuality: true, ProjectAnalysis: true,
		NoBuildExecution: target.Fork, Gate: gate, WebhookContext: ci,
	})
}

func (s *Service) StartAnalysis(ctx context.Context, actor string, tenantID shared.ID, key string, coverage *measure.CoverageReport) (ports.ScanJob, error) {
	if err := requireActor(actor); err != nil {
		return ports.ScanJob{}, err
	}
	if s.scanner == nil {
		return ports.ScanJob{}, fmt.Errorf("%w: project analysis is not configured", shared.ErrValidation)
	}
	p, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return ports.ScanJob{}, err
	}
	gate, err := s.resolveManagedGate(ctx, tenantID, p.GateID)
	if err != nil {
		return ports.ScanJob{}, err
	}
	request, err := s.projectAcquireRequest(ctx, p)
	if err != nil {
		return ports.ScanJob{}, err
	}
	return s.scanner.StartScanWithOptions(ctx, actor, e.ID, request, scauc.ScanOptions{Mode: scauc.ScanModeFull, CodeQuality: true, ProjectAnalysis: true, LineCoverage: coverage, Gate: gate})
}

type WebhookAnalysisInput struct {
	Ref                   string
	Commit                string
	PullRequest           bool
	DisableGitCredentials bool
	NoBuildExecution      bool
}

// StartWebhookAnalysis queues an analysis for an already-stored Project from an
// authenticated SCM webhook. The repository URL is always the Project's source
// binding; provider payloads may select only the ref and immutable commit.
func (s *Service) StartWebhookAnalysis(ctx context.Context, actor string, tenantID, projectID shared.ID, in WebhookAnalysisInput) (ports.ScanJob, error) {
	if err := requireActor(actor); err != nil {
		return ports.ScanJob{}, err
	}
	if s.scanner == nil {
		return ports.ScanJob{}, fmt.Errorf("%w: project analysis is not configured", shared.ErrValidation)
	}
	p, err := s.repo.GetByID(ctx, tenantID, projectID)
	if err != nil {
		return ports.ScanJob{}, fmt.Errorf("get webhook project: %w", err)
	}
	if p == nil || p.SourceBinding.Kind != project.SourceGit {
		return ports.ScanJob{}, fmt.Errorf("%w: webhook project must use a git source", shared.ErrValidation)
	}
	e, err := s.engagements.GetByProjectID(ctx, tenantID, p.ID)
	if err != nil {
		return ports.ScanJob{}, fmt.Errorf("get project analysis context: %w", err)
	}
	gate, err := s.resolveManagedGate(ctx, tenantID, p.GateID)
	if err != nil {
		return ports.ScanJob{}, err
	}
	ref := strings.TrimSpace(in.Ref)
	request := ports.AcquireRequest{
		Kind: p.SourceBinding.Kind, Value: p.SourceBinding.Value,
		Ref: ref, Commit: strings.TrimSpace(in.Commit),
		DisableGitCredentials: in.DisableGitCredentials,
	}
	if in.PullRequest {
		request.BaseRef = p.SourceBinding.DefaultBranch
		if request.BaseRef == "" {
			request.BaseRef = p.SourceBinding.Ref
		}
	} else {
		request.BaseRef = p.SourceBinding.BaseRef
	}
	return s.scanner.StartScanWithOptions(ctx, actor, e.ID, request, scauc.ScanOptions{
		Mode: scauc.ScanModeFull, CodeQuality: true, ProjectAnalysis: true,
		NoBuildExecution: in.NoBuildExecution, Gate: gate,
	})
}

func (s *Service) projectAcquireRequest(ctx context.Context, p *project.Project) (ports.AcquireRequest, error) {
	if err := ownArchive(p); err != nil {
		return ports.AcquireRequest{}, err
	}
	request := ports.AcquireRequest{Kind: p.SourceBinding.Kind, Value: p.SourceBinding.Value, Ref: p.SourceBinding.Ref}
	if p.SourceBinding.Kind != project.SourceGit || p.SourceBinding.BaseRef != "" {
		request.BaseRef = p.SourceBinding.BaseRef
		return request, nil
	}
	if p.SourceBinding.Ref == "" || s.analyses == nil {
		return request, nil
	}
	// Diff against the previous analysis on the SAME branch. result.SourceRef, which becomes the
	// stored branch, is this request's Ref, so the branch we key on here is p.SourceBinding.Ref.
	previous, err := s.analyses.Latest(ctx, p.TenantID, p.ID, p.SourceBinding.Ref)
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return ports.AcquireRequest{}, fmt.Errorf("read comparison baseline: %w", err)
	}
	if err == nil && previous.SourceRevision.Kind == projectanalysis.ScanKindGit && previous.SourceCommit != "" {
		request.BaseRef, request.BaseCommit = p.SourceBinding.Ref, previous.SourceCommit
	}
	return request, nil
}

func (s *Service) AnalysisStatus(ctx context.Context, tenantID shared.ID, key string) (ports.ScanJob, error) {
	if s.scanner == nil && s.jobs == nil {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	_, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return ports.ScanJob{}, err
	}
	if s.jobs != nil {
		return s.jobs.LatestProjectAnalysisForEngagement(ctx, e.ID)
	}
	return ports.ScanJob{}, shared.ErrNotFound
}

type LatestAnalysis struct {
	Analysis projectanalysis.Analysis
	Result   []byte
}

// LatestAnalysis returns the newest completed analysis. An empty branch means the latest across all
// branches (the default); a non-empty branch restricts the result to that branch.
func (s *Service) LatestAnalysis(ctx context.Context, tenantID shared.ID, key, branch string) (LatestAnalysis, error) {
	if s.analyses == nil {
		return LatestAnalysis{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return LatestAnalysis{}, err
	}
	analysis, result, err := s.analyses.LatestWithResult(ctx, tenantID, p.ID, branch)
	if err != nil {
		return LatestAnalysis{}, err
	}
	return LatestAnalysis{Analysis: analysis, Result: result}, nil
}

// ListAnalyses returns one immutable Project history page, newest first. An empty branch means all
// branches; a non-empty branch restricts the page to analyses produced on that branch.
func (s *Service) ListAnalyses(ctx context.Context, tenantID shared.ID, key, branch string, limit int, beforeCreatedAt time.Time, beforeID shared.ID) ([]projectanalysis.Analysis, bool, error) {
	if s.analyses == nil {
		return nil, false, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, false, err
	}
	return s.analyses.List(ctx, tenantID, p.ID, branch, limit, beforeCreatedAt, beforeID)
}

// Branches returns the distinct branch values recorded for the Project, sorted.
func (s *Service) Branches(ctx context.Context, tenantID shared.ID, key string) ([]projectanalysis.BranchInfo, error) {
	if s.analyses == nil {
		return nil, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	names, err := s.analyses.Branches(ctx, tenantID, p.ID)
	if err != nil {
		return nil, err
	}
	defaultBranch := p.SourceBinding.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = p.SourceBinding.Ref
	}
	out := make([]projectanalysis.BranchInfo, 0, len(names))
	for _, name := range names {
		out = append(out, projectanalysis.BranchInfo{Name: name, Kind: projectanalysis.ClassifyBranch(name, defaultBranch)})
	}
	return out, nil
}

// GetAnalysis returns one snapshot without disclosing another Project's history.
func (s *Service) GetAnalysis(ctx context.Context, tenantID shared.ID, key, id string) (projectanalysis.Analysis, error) {
	if s.analyses == nil {
		return projectanalysis.Analysis{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return projectanalysis.Analysis{}, err
	}
	analysis, err := s.analyses.Get(ctx, tenantID, p.ID, shared.ID(id))
	if err != nil {
		return projectanalysis.Analysis{}, err
	}
	// The store keys analyses by project id and never persists the key, so an analysis read back
	// carries no project identity of its own. Resolving it required the project, so the key is
	// known here, and a caller that asked for a named project can check it got that project's
	// analysis rather than taking the answer on trust.
	analysis.ProjectKey = p.Key
	return analysis, nil
}

// RecordProjectAnalysis is called by SCA only after a successful pipeline and
// before its ScanJob becomes succeeded. Non-Project scans intentionally no-op.
func (s *Service) RecordProjectAnalysis(ctx context.Context, engagementID shared.ID, jobID string, completedAt time.Time, result *scauc.ScanResult) error {
	var ci *projectanalysis.CIContext
	if result != nil {
		ci = result.WebhookContext
	}
	return s.recordProjectAnalysis(ctx, engagementID, jobID, completedAt, result, projectanalysis.OriginServer, ci)
}

// ImportAnalysisInput is a scan result a pipeline produced with synapse-cli and is handing to the
// server to record as this project's next analysis.
type ImportAnalysisInput struct {
	Actor  string
	CI     projectanalysis.CIContext
	Result *scauc.ScanResult
}

// ImportAnalysis records a pipeline-produced scan result as an immutable project analysis.
//
// This is the join the product lacked: synapse-cli was a self-contained gate whose result died with
// the process, and the console was fed only by scans the server ran itself. Everything after the
// scan is shared with the server path, on purpose. The same recorder builds the same aggregate, so
// the analysis takes its place in the history, moves the trend, evaluates the project's managed
// quality gate, and carries ratings, issues and hotspots exactly as a server analysis would. The
// only things that differ are what the pipeline is trusted to say: the source is the pipeline's
// checkout and the branch and commit are the pipeline's claim, which is why the analysis is marked
// OriginCI and carries the CI context for the reader to see.
//
// The gate is deliberately NOT taken from the payload. The project's managed gate is the server's
// policy, and a pipeline that could ship its own gate definition could ship a passing one.
// ciImportInternalError preserves the cause in server logs while marking
// infrastructure failures as internal-only at the HTTP boundary.
type ciImportInternalError struct {
	message string
	cause   error
}

func (e ciImportInternalError) Error() string {
	if e.cause == nil {
		return e.message
	}
	return e.message + ": " + e.cause.Error()
}

func (e ciImportInternalError) Unwrap() error { return e.cause }

// InternalOnly prevents wrapped domain sentinels in infrastructure errors
// from exposing internal diagnostics through the public HTTP error mapper.
func (ciImportInternalError) InternalOnly() {}

func (s *Service) ImportAnalysis(ctx context.Context, tenantID shared.ID, key string, in ImportAnalysisInput) (projectanalysis.Analysis, error) {
	if err := requireActor(in.Actor); err != nil {
		return projectanalysis.Analysis{}, err
	}
	if in.Result == nil {
		return projectanalysis.Analysis{}, fmt.Errorf("%w: a scan result is required", shared.ErrValidation)
	}
	if s.analyses == nil {
		return projectanalysis.Analysis{}, fmt.Errorf("%w: project analysis is not configured", shared.ErrValidation)
	}
	// Match the engine-outcome limit enforced when scan results are sealed.
	if len(in.Result.EngineOutcomes) > 64 {
		return projectanalysis.Analysis{}, fmt.Errorf("%w: too many engine outcomes", shared.ErrValidation)
	}
	ci, err := in.CI.Normalize()
	if err != nil {
		return projectanalysis.Analysis{}, fmt.Errorf("%w: %v", shared.ErrValidation, err)
	}
	p, e, err := s.analysisContext(ctx, tenantID, key)
	if err != nil {
		return projectanalysis.Analysis{}, err
	}

	result := *in.Result
	// Source reaches a CI analysis only through PublishSource, which captures it server-side. A capture
	// claimed in the payload (capabilities, manifest, backend) is the server's metadata, not the pipeline's.
	result.SourceCapture = nil
	// The pipeline's branch and commit stand in for what the server would have resolved from its
	// own clone. They are claims, and the analysis says so through its origin.
	if result.SourceRef == "" {
		result.SourceRef = ci.Branch
	}
	result.Gate = qualitygate.Gate{} // the server's managed gate decides, never the payload's
	now := s.clock.Now().UTC()
	jobID := s.ids.NewID().String()

	// A CI import is not successful until its analysis is persisted. The
	// notification capture trigger observes succeeded scan jobs, so this row
	// starts as running even though the CI pipeline already completed.
	var job ports.ScanJob
	if s.jobs != nil {
		job = ports.ScanJob{
			ID: jobID, EngagementID: e.ID.String(), Target: result.Target, Kind: "ci-import",
			Status: ports.ScanRunning, Stage: "importing", Progress: 99,
			StartedAt: now, DebugEvents: []ports.ScanDebugEvent{},
		}
		if err := s.jobs.CreateRunning(ctx, job); err != nil {
			return projectanalysis.Analysis{}, ciImportInternalError{message: "record imported scan job failed", cause: err}
		}
	}
	// Rejections never pass through succeeded, including failures after the
	// analysis write such as an unavailable audit chain or final read.
	rejectImport := func(cause error, safeReason string) (projectanalysis.Analysis, error) {
		if s.jobs != nil {
			finished := s.clock.Now().UTC()
			// The job error is exposed in scan history; never persist raw
			// validation or audit errors that may include credentials or URLs.
			job.Status, job.Stage, job.Error = ports.ScanFailed, "import-rejected", safeReason
			job.FinishedAt = &finished
			// The original request may already be cancelled. Preserve its
			// tenant context while compensating the admitted running job.
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.completionTimeout())
			defer cancel()
			if saveErr := s.jobs.Save(cleanupCtx, job); saveErr != nil {
				return projectanalysis.Analysis{}, ciImportInternalError{message: "CI import rejected but could not finalize scan history", cause: errors.Join(cause, saveErr)}
			}
		}
		return projectanalysis.Analysis{}, cause
	}

	var ciPtr *projectanalysis.CIContext
	if !ci.Empty() {
		ciPtr = &ci
	}
	if err := s.recordProjectAnalysis(ctx, e.ID, jobID, now, &result, projectanalysis.OriginCI, ciPtr); err != nil {
		return rejectImport(err, "CI import analysis rejected")
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, ports.AuditEntry{
			Actor: in.Actor, Action: "project.analysis.imported", Target: p.ID.String(),
			Metadata: map[string]string{
				"project_key": p.Key, "analysis_id": jobID, "origin": string(projectanalysis.OriginCI),
				"ci_provider": ci.Provider, "ci_branch": ci.Branch, "ci_run_url": ci.RunURL,
				"findings": strconv.Itoa(len(result.Findings)),
			},
			At: now,
		}); err != nil {
			return rejectImport(ciImportInternalError{message: "audit imported analysis failed", cause: err}, "CI import audit failed")
		}
	}
	analysis, err := s.analyses.Get(ctx, tenantID, p.ID, shared.ID(jobID))
	if err != nil {
		return rejectImport(ciImportInternalError{message: "read imported analysis failed", cause: err}, "CI import analysis lookup failed")
	}
	// Only this final transition can capture scan.completed for CI imports.
	if s.jobs != nil {
		finished := s.clock.Now().UTC()
		job.Status, job.Stage, job.Progress = ports.ScanSucceeded, "imported", 100
		job.FinishedAt = &finished
		job.NotificationSnapshot = result.NotificationScanSummary(job.Target, job.Kind)
		// Once the analysis and audit are accepted, finish the durable job
		// even if the CI HTTP caller disconnects at this final transition.
		finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.completionTimeout())
		defer cancel()
		if err := s.jobs.Save(finishCtx, job); err != nil {
			return projectanalysis.Analysis{}, ciImportInternalError{message: "finalize imported scan job failed", cause: err}
		}
	}
	return analysis, nil
}

// baselineBranchForRecording returns the branch whose latest analysis is the New-Code baseline. A
// pull-request analysis (PR number + target branch both known) is a first-class object whose New Code is
// what it adds relative to the branch it will merge into, so its baseline is the merge target branch,
// not the PR head's own history. Any other analysis diffs against its own recording branch.
func baselineBranchForRecording(recordingBranch string, ci *projectanalysis.CIContext) string {
	if target := ci.PullRequestTarget(); target != "" {
		return target
	}
	return recordingBranch
}

// recordProjectAnalysis is the shared recorder behind a server scan and a pipeline import. origin
// and ci are the only things the two callers supply differently.
func (s *Service) recordProjectAnalysis(ctx context.Context, engagementID shared.ID, jobID string, completedAt time.Time, result *scauc.ScanResult, origin projectanalysis.Origin, ci *projectanalysis.CIContext) (recordErr error) {
	if result == nil {
		return fmt.Errorf("project analysis result is required")
	}
	e, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("get project analysis context: %w", err)
	}
	if e.ProjectID.IsZero() {
		return nil
	}
	if s.analyses == nil {
		return fmt.Errorf("project analysis store is not configured")
	}
	p, err := s.repo.GetByID(ctx, e.TenantID, e.ProjectID)
	if err != nil {
		return fmt.Errorf("get project for analysis: %w", err)
	}
	// Captured source is deleted when no analysis references it. Inside a caller's transaction that
	// decision waits for the rollback, run outside the transaction; otherwise it runs on this error.
	compensate := func(ctx context.Context) {
		if s.sourceArtifacts == nil {
			return
		}
		// WithoutCancel, not Background: the compensation must survive the request being canceled
		// AND keep the ctx values, because the analysis store is tenant-scoped now.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.completionTimeout())
		defer cancel()
		if _, err := s.analyses.Get(cleanupCtx, p.TenantID, p.ID, shared.ID(jobID)); err == nil || !errors.Is(err, shared.ErrNotFound) {
			return
		}
		_ = s.sourceArtifacts.DeleteAnalysis(cleanupCtx, p.TenantID, p.ID, jobID)
	}
	if !aftercommit.OnRollback(ctx, compensate) {
		defer func() {
			if recordErr != nil {
				compensate(ctx)
			}
		}()
	}
	// The New-Code baseline is the previous analysis on the SAME branch as the one being recorded,
	// so a feature branch diffs against its own history, not whichever branch scanned last.
	recordingBranch := projectanalysis.Analysis{SourceRef: result.SourceRef, CI: ci}.Branch()
	var baseline *projectanalysis.Analysis
	previous, err := s.analyses.Latest(ctx, p.TenantID, p.ID, baselineBranchForRecording(recordingBranch, ci))
	switch {
	case err == nil:
		baseline = &previous
	case !errors.Is(err, shared.ErrNotFound):
		return fmt.Errorf("read baseline analysis: %w", err)
	}
	// Complexity trend has a stricter baseline policy than the existing new-code counters: an empty
	// branch is a wildcard in the store and must never accidentally compare two unrelated branches.
	var complexityBaseline *projectanalysis.Analysis
	complexityBaselineReason := ""
	if recordingBranch == "" {
		if baseline != nil {
			complexityBaselineReason = "unknown_branch"
		}
	} else if baseline != nil {
		if baseline.SourceRevision.Kind != projectScanKind(p.SourceBinding.Kind) {
			complexityBaselineReason = "incompatible_source"
		} else {
			complexityBaseline = baseline
		}
	}
	detection := append([]finding.Finding{}, result.Findings...)
	if result.CodeQuality != nil {
		detection = append(detection, result.CodeQuality.Findings...)
	}
	detection = finding.Publishable(detection)
	// Profiles describe the rules active at detection time. Apply them before the
	// mutable issue/hotspot lifecycle is overlaid so immutable Code annotations stay historical.
	if s.profiles != nil {
		overlay, err := s.profiles.OverlayForProject(ctx, p.TenantID, p.DefaultProfileByLang)
		if err != nil {
			return fmt.Errorf("resolve project quality profiles: %w", err)
		}
		detection = overlay.Apply(detection)
	}
	all := append([]finding.Finding(nil), detection...)
	if s.findings != nil {
		persisted, err := s.findings.ListByEngagement(ctx, engagementID)
		if err != nil {
			return fmt.Errorf("list persisted findings: %w", err)
		}
		statuses := make(map[string]finding.Status, len(persisted))
		for _, item := range persisted {
			if key := finding.Identity(item); key != "" {
				statuses[key] = item.Status
			}
		}
		for i := range all {
			if status, ok := statuses[finding.Identity(all[i])]; ok {
				all[i].Status = status
			}
		}
	}
	if s.ruleCatalog == nil {
		return fmt.Errorf("classify project hotspots: rule catalog is not configured")
	}
	issues, candidates, err := hotspotsuc.Classify(ctx, all, s.ruleCatalog)
	if err != nil {
		return fmt.Errorf("classify project hotspots: %w", err)
	}
	loc := 0
	if result.CodeQuality != nil {
		loc = result.CodeQuality.Inventory.Totals().CodeLines
	}

	// Compute Hotspot Summaries
	existingMap := map[string]hotspot.Hotspot{}
	if s.hotspots != nil && len(candidates) > 0 {
		keys := make([]string, 0, len(candidates))
		for _, c := range candidates {
			keys = append(keys, c.Key)
		}
		// Only the hotspots this analysis touches: paging the Project's whole hotspot history was
		// quadratic in it and ran inside the completion transaction (#1559 section 2).
		found, err := s.hotspots.HotspotsByKeys(ctx, p.TenantID, p.ID, keys)
		if err != nil {
			return fmt.Errorf("read project hotspots: %w", err)
		}
		existingMap = found
	}

	hsTotal := len(candidates)
	hsReviewed := 0
	newHsTotal := 0
	newHsReviewed := 0

	introduced := projectanalysis.Introduced(baseline, ci, result.FileChanges)
	for _, c := range candidates {
		ex, found := existingMap[c.Key]
		isNew := (!found || baseline == nil || ex.FirstSeenAt.After(baseline.CreatedAt)) && introduced(c.SourceLocation, c.FindingIdentity)

		if isNew {
			newHsTotal++
		}

		if found {
			// Reappearance of a fixed hotspot => becomes to_review (unreviewed)
			if ex.Status == hotspot.StatusFixed && completedAt.After(ex.LastSeenAt) {
				if !isNew {
					newHsTotal++ // Reopened hotspot is tracked as new code
				}
				continue
			}
			if ex.Status.Reviewed() {
				hsReviewed++
				if isNew {
					newHsReviewed++
				}
			}
		}
	}

	overallHsSummary, _ := hotspot.NewSummary(hsTotal, hsReviewed)
	newHsSummary, _ := hotspot.NewSummary(newHsTotal, newHsReviewed)

	gate := result.Gate
	gateSource := ""
	if p.GateID != "" {
		gateSource = "managed"
	}
	if len(gate.Conditions) == 0 {
		var err error
		gate, err = s.resolveManagedGate(ctx, p.TenantID, p.GateID)
		if err != nil {
			return err
		}
	}
	if p.GateID == "" && len(gate.Conditions) > 0 {
		gateSource = "repository"
	}
	issueCandidates, err := issuesuc.Project(ctx, issues, s.ruleCatalog)
	if err != nil {
		return fmt.Errorf("project issues: %w", err)
	}
	// A prior triage decision (accepted/false-positive/won't-fix) carries forward:
	// the resolved issue stays exempt from this analysis's quality gate.
	exempt := result.GateExemptKeys(issues)
	if s.issues != nil {
		resolved, rErr := s.issues.ResolvedIssueKeys(ctx, p.TenantID, p.ID)
		if rErr != nil {
			return fmt.Errorf("carry forward resolved issues: %w", rErr)
		}
		for k := range resolved {
			exempt[k] = true
		}
	}

	var issueInputs []measure.IssueInput
	// A full scan lists each code-quality finding twice: in result.Findings and in the code-quality report.
	// Keep the first per identity, as the issue summary does.
	counted := make(map[string]bool, len(issues))
	for _, f := range issues {
		key := finding.Identity(f)
		if counted[key] {
			continue
		}
		counted[key] = true
		if !f.Kind.IsRuleBased() {
			continue
		}
		path := ""
		if f.SourceLocation != nil && f.SourceLocation.Validate() == nil {
			path = f.SourceLocation.File
		} else {
			path, _, _ = qualitygate.FileLineOf(f.DedupKey)
		}
		issueInputs = append(issueInputs, measure.IssueInput{
			Path:     path,
			RuleKey:  rule.Key(f.RuleKey),
			Severity: f.Severity,
		})
	}
	for _, candidate := range candidates {
		path := ""
		if candidate.SourceLocation != nil && candidate.SourceLocation.Validate() == nil {
			path = candidate.SourceLocation.File
		} else if legacyPath, _, ok := qualitygate.FileLineOf(candidate.FindingIdentity); ok {
			path = legacyPath
		}
		issueInputs = append(issueInputs, measure.IssueInput{
			Path:     path,
			RuleKey:  rule.Key(candidate.RuleKey),
			Severity: candidate.Severity,
		})
	}

	resolver := &ruleResolver{catalog: s.ruleCatalog, ctx: ctx}

	var inventory measure.Inventory
	var compPtr *measure.ComplexityReport
	var dupPtr *measure.DuplicationReport
	var couplingPtr *measure.CouplingReport
	var behavioralPtr *measure.BehavioralHotspotsReport
	if result.CodeQuality != nil {
		inventory = result.CodeQuality.Inventory
		compPtr = result.CodeQuality.Complexity
		dupPtr = result.CodeQuality.Duplication
		couplingPtr = result.CodeQuality.Coupling
		behavioralPtr = result.CodeQuality.BehavioralHotspots
		if couplingPtr != nil {
			if err := couplingPtr.Validate(); err != nil {
				return fmt.Errorf("validate coupling report: %w", err)
			}
		}
		if behavioralPtr != nil {
			if err := behavioralPtr.Validate(); err != nil {
				return fmt.Errorf("validate behavioral hotspots report: %w", err)
			}
			if result.SourceCommit != "" && behavioralPtr.HeadCommit != "" && result.SourceCommit != behavioralPtr.HeadCommit {
				return fmt.Errorf("validate behavioral hotspots report: source commit does not match history head")
			}
			if behavioralPtr.Availability != measure.BehavioralUnavailable {
				rebuilt, err := measure.BuildBehavioralHotspots(measure.BuildBehavioralHotspotsInput{
					Inventory: inventory, Complexity: compPtr, Commits: behavioralPtr.Commits,
					HeadCommit: behavioralPtr.HeadCommit, RequestedCommits: behavioralPtr.RequestedCommits,
					EvaluatedCommits: behavioralPtr.EvaluatedCommits, ReachedRoot: behavioralPtr.ReachedRoot,
					HistoryAvailable: true,
				})
				if err != nil {
					return fmt.Errorf("rebuild behavioral hotspots report: %w", err)
				}
				behavioralPtr = &rebuilt
			}
		}
	}

	snapshot, err := measure.BuildSnapshot(measure.BuildSnapshotInput{
		Inventory:    inventory,
		Complexity:   compPtr,
		Coverage:     result.LineCoverage,
		Duplication:  dupPtr,
		Issues:       issueInputs,
		RuleCatalog:  resolver,
		ChangedLines: projectanalysis.ChangedLineSet(result.FileChanges),
	})
	if err != nil {
		return fmt.Errorf("build measure snapshot: %w", err)
	}
	analysisTruncated, _ := codeQualityTruncated(result)
	analysisCoverage := cloneCoverageReport(result.LineCoverage)
	if analysisCoverage != nil {
		allowed := make(map[string]struct{})
		for _, node := range snapshot.Nodes {
			if node.Kind == measure.NodeFile {
				allowed[node.Path] = struct{}{}
			}
		}
		analysisCoverage.NormalizeLines(allowed)
	}

	// The result of a pipeline did not pass through the comparison of this server.
	measured := measuredFiles(snapshot)
	result.FileChanges = slices.Clone(result.FileChanges)
	for i, change := range result.FileChanges {
		if origin != projectanalysis.OriginServer || !result.LiteralDiffPaths {
			change.BaseMeasured = false
			result.FileChanges[i].BaseMeasured = false
		}
		if !projectanalysis.ChangeShown(change, measured) {
			result.FileChanges[i] = change.WithoutText()
		}
	}
	capabilities := projectanalysis.SourceCapabilities{
		Source: projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}, Comparison: projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained},
		UnifiedDiff: projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}, SplitDiff: projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained}, Highlighting: projectanalysis.Capability{Reason: projectanalysis.UnavailableNotRetained},
	}
	manifest := projectanalysis.SourceManifest{}
	sourceBackend := ""
	if result.SourceCapture != nil {
		capabilities, manifest = result.SourceCapture.Capabilities, result.SourceCapture.Manifest
		sourceBackend = result.SourceCapture.Backend
	}
	capabilities, manifest = reconcileSourceCapture(snapshot, capabilities, manifest)
	if !capabilities.Source.Available {
		sourceBackend = ""
	}
	comparison := result.Comparison
	if comparison.Available && comparison.Validate() == nil && capabilities.Source.Available {
		capabilities.Comparison = projectanalysis.Capability{Available: true}
		capabilities.UnifiedDiff = projectanalysis.Capability{Available: true}
		capabilities.SplitDiff = projectanalysis.Capability{Available: true}
	} else if capabilities.Source.Available {
		reason := comparison.Reason
		if !reason.Valid() {
			reason = projectanalysis.UnavailableNoComparableBase
		}
		comparison = projectanalysis.Comparison{Reason: reason}
		capabilities.Comparison = projectanalysis.Capability{Reason: reason}
		capabilities.UnifiedDiff = projectanalysis.Capability{Reason: reason}
		capabilities.SplitDiff = projectanalysis.Capability{Reason: reason}
	}
	annotations := buildAnnotationsWithCatalog(ctx, detection, baseline, introduced, s.ruleCatalog)
	analysis, err := projectanalysis.Build(projectanalysis.Input{
		ID: jobID, TenantID: p.TenantID, ProjectID: p.ID, ProjectKey: p.Key, CreatedAt: completedAt,
		Origin: origin, CI: ci,
		SourceRef: result.SourceRef, SourceCommit: result.SourceCommit,
		SourceRevision: projectanalysis.SourceRevision{Kind: projectScanKind(p.SourceBinding.Kind), Head: result.SourceCommit, Base: comparison.BaseCommit, MergeBase: comparison.MergeBase, AnalysisID: jobID},
		Capabilities:   capabilities, SourceManifest: manifest, SourceBackend: sourceBackend, Comparison: comparison, FileChanges: result.FileChanges, Annotations: annotations,
		Findings: issues, Gate: gate, GateSource: gateSource, GateExempt: exempt, LinesOfCode: loc,
		Coverage: analysisCoverage, Duplication: dupPtr, Coupling: couplingPtr, BehavioralHotspots: behavioralPtr, AnalysisTruncated: analysisTruncated, Previous: baseline,
		ComplexityBaseline: complexityBaseline, ComplexityBaselineReason: complexityBaselineReason,
		Hotspots: overallHsSummary, NewHotspots: newHsSummary, Snapshot: snapshot,
		RatingGaps: analysisRatingGaps(result, origin),
	})
	if err != nil {
		return fmt.Errorf("build project analysis: %w", err)
	}
	analysis.LiteralDiffPaths = origin == projectanalysis.OriginServer && result.LiteralDiffPaths
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal project analysis result: %w", err)
	}
	if analysis.ChangedLinesOnly() {
		// The issue and hotspot lists describe the Project. Projecting a change into them would also mark its
		// issues as seen before, so the next full analysis would not list them as new.
		if err := s.analyses.SaveWithResult(ctx, analysis, data); err != nil {
			return fmt.Errorf("save project analysis: %w", err)
		}
	} else if projectionStore, ok := s.analyses.(ports.ProjectIssueProjectionStore); ok {
		if err := projectionStore.SaveWithResultAndProjections(ctx, analysis, data, candidates, issueCandidates); err != nil {
			return fmt.Errorf("save project analysis and projections: %w", err)
		}
	} else if projectionStore, ok := s.analyses.(ports.ProjectAnalysisProjectionStore); ok {
		// A store that can persist hotspots but not issues must not silently drop the
		// issue projection while marking the analysis complete: fail closed instead.
		if len(issueCandidates) > 0 {
			return fmt.Errorf("save project analysis and projections: store cannot persist issue projections")
		}
		if err := projectionStore.SaveWithResultAndHotspots(ctx, analysis, data, candidates); err != nil {
			return fmt.Errorf("save project analysis and hotspots: %w", err)
		}
	} else if len(candidates) > 0 {
		return fmt.Errorf("save project analysis and hotspots: projection store is not configured")
	} else if err := s.analyses.SaveWithResult(ctx, analysis, data); err != nil {
		return fmt.Errorf("save project analysis: %w", err)
	}
	// Retention pruning is best effort and decoration writes to the forge. Inside a completion
	// transaction a failed best-effort write would abort the transaction and a network call would hold
	// it open, so both run after commit when the caller collects them (#1559 section 2).
	aftercommit.Do(ctx, func(ctx context.Context) { s.pruneShortLivedBranch(ctx, p, recordingBranch) })
	if !result.WebhookFork {
		aftercommit.Do(ctx, func(ctx context.Context) { s.decorateProjectAnalysis(ctx, analysis) })
	}
	return nil
}

// pruneShortLivedBranch retires stale analyses on a short-lived (feature/PR) branch after a new one is
// recorded, keeping the newest shortLivedBranchKeep. It is fail-soft: the analysis is already persisted,
// so a prune error never fails it. Long-lived branches (main, release lines, the project default) are
// never pruned, so their history is retained in full.
func (s *Service) pruneShortLivedBranch(ctx context.Context, p *project.Project, branch string) {
	if s.shortLivedBranchKeep < 1 || p == nil || s.analyses == nil {
		return
	}
	defaultBranch := p.SourceBinding.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = p.SourceBinding.Ref
	}
	// Without a known default branch, short-lived classification is not trustworthy: a non-conventional
	// mainline (for example "production" or "staging") would look short-lived. Retain everything rather
	// than risk pruning a real mainline's history.
	if defaultBranch == "" {
		return
	}
	if !projectanalysis.IsShortLivedBranch(branch, defaultBranch) {
		return
	}
	if _, err := s.analyses.PruneBranchAnalyses(ctx, p.TenantID, p.ID, branch, s.shortLivedBranchKeep); err != nil {
		slog.Warn("short-lived branch analysis prune failed; the analysis result is unchanged",
			"error", err, "project", p.ID.String(), "branch", branch)
	}
}

// ListHotspots returns projections belonging to the requested tenant and Project for the current analysis lens.
func (s *Service) ListHotspots(ctx context.Context, tenantID shared.ID, key string, filter hotspot.ListFilter) (hotspot.Page, error) {
	if s.hotspots == nil || s.analyses == nil {
		return hotspot.Page{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return hotspot.Page{}, err
	}
	latestMap, err := s.analyses.LatestForProjects(ctx, tenantID, []shared.ID{p.ID})
	if err != nil {
		return hotspot.Page{}, err
	}
	latest, ok := latestMap[p.ID]
	if !ok {
		// Empty page with A-grade summary
		summary, _ := hotspot.NewSummary(0, 0)
		return hotspot.Page{Summary: summary, Facets: hotspot.Facets{Statuses: map[string]int{}, RuleKeys: map[string]int{}, Severities: map[string]int{}}}, nil
	}

	page, summary, err := s.hotspots.ListAnalysisHotspots(ctx, tenantID, p.ID, shared.ID(latest.ID), filter.Lens, filter)
	if err != nil {
		return hotspot.Page{}, err
	}
	page.Summary = summary
	return page, nil
}

// GetHotspot returns one projection only after the Project has been resolved in the caller's tenant.
func (s *Service) GetHotspot(ctx context.Context, tenantID shared.ID, key string, hotspotID shared.ID) (hotspot.Hotspot, error) {
	if s.hotspots == nil {
		return hotspot.Hotspot{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return hotspot.Hotspot{}, err
	}
	return s.hotspots.GetHotspot(ctx, tenantID, p.ID, hotspotID)
}

// TransitionHotspot applies a human review decision to a hotspot.
func (s *Service) TransitionHotspot(ctx context.Context, actor string, tenantID shared.ID, key string, hotspotID shared.ID, to hotspot.Status, rationale string, expectedVersion int) (hotspot.Hotspot, hotspot.ReviewEvent, error) {
	if err := requireActor(actor); err != nil {
		return hotspot.Hotspot{}, hotspot.ReviewEvent{}, err
	}
	if s.hotspots == nil {
		return hotspot.Hotspot{}, hotspot.ReviewEvent{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return hotspot.Hotspot{}, hotspot.ReviewEvent{}, err
	}

	cmd := hotspot.TransitionCommand{
		TenantID:        p.TenantID,
		ProjectID:       p.ID,
		HotspotID:       hotspotID,
		EventID:         s.ids.NewID(),
		To:              to,
		Actor:           actor,
		Rationale:       rationale,
		ExpectedVersion: expectedVersion,
	}
	updated, event, err := s.hotspots.TransitionHotspot(ctx, cmd)
	if err != nil {
		return hotspot.Hotspot{}, hotspot.ReviewEvent{}, fmt.Errorf("transition hotspot: %w", err)
	}

	if err := s.audit.Record(ctx, ports.AuditEntry{
		Actor:  actor,
		Action: "project.hotspot.review",
		Target: p.ID.String(),
		Metadata: map[string]string{
			"project":    p.Key,
			"hotspot_id": hotspotID.String(),
			"to":         string(to),
		},
		At: s.clock.Now(),
	}); err != nil {
		return hotspot.Hotspot{}, hotspot.ReviewEvent{}, fmt.Errorf("audit hotspot review: %w", err)
	}

	return updated, event, nil
}

// HotspotHistory returns the immutable review event history of a hotspot.
func (s *Service) HotspotHistory(ctx context.Context, tenantID shared.ID, key string, hotspotID shared.ID) ([]hotspot.ReviewEvent, error) {
	if s.hotspots == nil {
		return nil, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	return s.hotspots.HotspotHistory(ctx, p.TenantID, p.ID, hotspotID)
}

// ListIssues returns the tenant- and Project-scoped code-quality issues for the
// faceted explorer. Cross-tenant/unknown projects resolve to not-found via Get. An empty branch lists
// every issue the Project has recorded; a non-empty branch lists the issues in that branch's latest
// analysis.
func (s *Service) ListIssues(ctx context.Context, tenantID shared.ID, key, branch string, filter issue.ListFilter) (issue.Page, error) {
	if s.issues == nil {
		return issue.Page{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return issue.Page{}, err
	}
	if branch != "" {
		return s.listBranchIssues(ctx, p, branch, filter)
	}
	return s.issues.ListIssues(ctx, p.TenantID, p.ID, filter)
}

// GetIssue returns one issue only after the Project is resolved in the caller's tenant.
func (s *Service) GetIssue(ctx context.Context, tenantID shared.ID, key string, issueID shared.ID) (issue.Issue, error) {
	if s.issues == nil {
		return issue.Issue{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return issue.Issue{}, err
	}
	return s.issues.GetIssue(ctx, p.TenantID, p.ID, issueID)
}

// TransitionIssue applies an attributable, gate-affecting triage decision to an issue.
func (s *Service) TransitionIssue(ctx context.Context, actor string, tenantID shared.ID, key string, issueID shared.ID, to issue.Status, rationale string, expectedVersion int) (issue.Issue, issue.ReviewEvent, error) {
	if err := requireActor(actor); err != nil {
		return issue.Issue{}, issue.ReviewEvent{}, err
	}
	if s.issues == nil {
		return issue.Issue{}, issue.ReviewEvent{}, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return issue.Issue{}, issue.ReviewEvent{}, err
	}
	cmd := issue.TransitionCommand{
		TenantID:        p.TenantID,
		ProjectID:       p.ID,
		IssueID:         issueID,
		EventID:         s.ids.NewID(),
		To:              to,
		Actor:           actor,
		Rationale:       rationale,
		ExpectedVersion: expectedVersion,
	}
	updated, event, err := s.issues.TransitionIssue(ctx, cmd)
	if err != nil {
		return issue.Issue{}, issue.ReviewEvent{}, fmt.Errorf("transition issue: %w", err)
	}
	if err := s.audit.Record(ctx, ports.AuditEntry{
		Actor:  actor,
		Action: "project.issue.transition",
		Target: p.ID.String(),
		Metadata: map[string]string{
			"project":  p.Key,
			"issue_id": issueID.String(),
			"to":       string(to),
		},
		At: s.clock.Now(),
	}); err != nil {
		return issue.Issue{}, issue.ReviewEvent{}, fmt.Errorf("audit issue transition: %w", err)
	}
	return updated, event, nil
}

// IssueHistory returns the immutable, append-only lifecycle history of an issue.
func (s *Service) IssueHistory(ctx context.Context, tenantID shared.ID, key string, issueID shared.ID) ([]issue.ReviewEvent, error) {
	if s.issues == nil {
		return nil, shared.ErrNotFound
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	return s.issues.IssueHistory(ctx, p.TenantID, p.ID, issueID)
}

func (s *Service) resolveManagedGate(ctx context.Context, tenantID shared.ID, key string) (qualitygate.Gate, error) {
	if strings.TrimSpace(key) == "" {
		return qualitygate.Gate{}, nil
	}
	if s.gates == nil {
		return qualitygate.Gate{}, fmt.Errorf("%w: quality gate service is not configured", shared.ErrValidation)
	}
	gate, err := s.gates.Get(ctx, tenantID, key)
	if err != nil {
		return qualitygate.Gate{}, err
	}
	return gate, nil
}

func buildAnnotations(findings []finding.Finding, baseline *projectanalysis.Analysis) []projectanalysis.Annotation {
	return buildAnnotationsWithCatalog(context.Background(), findings, baseline, projectanalysis.Introduced(baseline, nil, nil), nil)
}

func buildAnnotationsWithCatalog(ctx context.Context, findings []finding.Finding, baseline *projectanalysis.Analysis, introduced func(*finding.SourceLocation, string) bool, catalog ports.RuleCatalog) []projectanalysis.Annotation {
	metadata := make(map[string]rule.Rule)
	for _, item := range findings {
		key := strings.TrimSpace(item.RuleKey)
		if key == "" || catalog == nil {
			continue
		}
		if _, ok := metadata[key]; ok {
			continue
		}
		if resolved, err := catalog.Get(ctx, rule.Key(key)); err == nil {
			metadata[key] = resolved
		}
	}
	previous := make(map[string]struct{})
	if baseline != nil {
		for _, item := range baseline.InternalIssues {
			previous[item.Key] = struct{}{}
		}
		for _, item := range baseline.Annotations {
			previous[item.FindingKey] = struct{}{}
		}
	}
	seen := make(map[string]struct{})
	out := make([]projectanalysis.Annotation, 0, len(findings))
	for _, item := range findings {
		key := finding.Identity(item)
		location := item.SourceLocation
		if location == nil || location.Validate() != nil {
			if file, line, ok := qualitygate.FileLineOf(item.DedupKey); ok {
				location = &finding.SourceLocation{File: file, StartLine: line, EndLine: line}
			}
		}
		if key == "" || location == nil || location.Validate() != nil {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		resolved := metadata[item.RuleKey]
		out = append(out, projectanalysis.Annotation{
			FindingKey: key, RuleKey: item.RuleKey, RuleName: resolved.Name, RuleType: resolved.Type, Message: item.Description,
			Kind: item.Kind, Severity: item.Severity, Status: item.Status, Location: *location, New: baseline == nil && introduced(location, key),
		})
		if _, existed := previous[key]; !existed && baseline != nil {
			out[len(out)-1].New = true
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FindingKey < out[j].FindingKey })
	return out
}

func reconcileSourceCapture(snapshot measure.Snapshot, capabilities projectanalysis.SourceCapabilities, manifest projectanalysis.SourceManifest) (projectanalysis.SourceCapabilities, projectanalysis.SourceManifest) {
	if !capabilities.Source.Available {
		return capabilities, projectanalysis.SourceManifest{}
	}
	files := make(map[string]struct{})
	for _, node := range snapshot.Nodes {
		if node.Kind == measure.NodeFile {
			files[node.Path] = struct{}{}
		}
	}
	out := projectanalysis.SourceManifest{Files: make([]projectanalysis.SourceFile, 0, len(manifest.Files)), Truncated: manifest.Truncated}
	for _, file := range manifest.Files {
		if _, ok := files[file.Path]; ok {
			out.Files = append(out.Files, file)
		}
	}
	if len(out.Files) == 0 && len(files) > 0 {
		capabilities = projectanalysis.SourceCapabilities{
			Source: projectanalysis.Capability{Reason: projectanalysis.UnavailableCaptureFailed}, Comparison: projectanalysis.Capability{Reason: projectanalysis.UnavailableCaptureFailed},
			UnifiedDiff: projectanalysis.Capability{Reason: projectanalysis.UnavailableCaptureFailed}, SplitDiff: projectanalysis.Capability{Reason: projectanalysis.UnavailableCaptureFailed}, Highlighting: projectanalysis.Capability{Reason: projectanalysis.UnavailableCaptureFailed},
		}
	}
	out.SetArtifactDigest()
	return capabilities, out
}

func (s *Service) Delete(ctx context.Context, actor string, tenantID shared.ID, key string) error {
	if err := requireActor(actor); err != nil {
		return err
	}
	p, err := s.repo.GetByKey(ctx, tenantID, strings.TrimSpace(key))
	if err != nil {
		return err
	}
	if s.engagements != nil {
		if e, err := s.engagements.GetByProjectID(ctx, tenantID, p.ID); err == nil {
			if err := s.engagements.Delete(ctx, e.ID); err != nil {
				return fmt.Errorf("delete project analysis context: %w", err)
			}
		} else if !errors.Is(err, shared.ErrNotFound) {
			return fmt.Errorf("get project analysis context: %w", err)
		}
	}
	// Every backend is attempted, so one unreachable store does not leave the others' captures behind.
	var sourceErrs []error
	for _, store := range s.sourceReaders {
		if err := store.DeleteProject(ctx, p.TenantID, p.ID); err != nil {
			sourceErrs = append(sourceErrs, fmt.Errorf("%s: %w", store.Backend(), err))
		}
	}
	if p.SourceBinding.Kind == project.SourceArchive && s.archives != nil {
		if err := s.archives.Delete(ctx, p.TenantID, p.ID); err != nil {
			sourceErrs = append(sourceErrs, fmt.Errorf("uploaded archive: %w", err))
		}
	}
	if err := errors.Join(sourceErrs...); err != nil {
		return fmt.Errorf("delete project source artifacts: %w", err)
	}
	if err := s.repo.DeleteByKey(ctx, tenantID, p.Key); err != nil {
		return fmt.Errorf("delete project: %w", err)
	}
	if err := s.audit.Record(ctx, ports.AuditEntry{Actor: actor, Action: "project.delete", Target: p.ID.String(), Metadata: map[string]string{"project": p.Key}, At: s.clock.Now()}); err != nil {
		return fmt.Errorf("audit project.delete: %w", err)
	}
	return nil
}

func cloneCoverageReport(in *measure.CoverageReport) *measure.CoverageReport {
	if in == nil {
		return nil
	}
	out := *in
	out.Files = append([]measure.FileCoverage(nil), in.Files...)
	out.Lines = measure.CloneLines(in.Lines)
	return &out
}

func projectScanKind(kind string) projectanalysis.ScanKind {
	switch kind {
	case ports.TargetGit:
		return projectanalysis.ScanKindGit
	case ports.TargetArchive:
		return projectanalysis.ScanKindArchive
	default:
		return projectanalysis.ScanKindLocal
	}
}

func requireActor(actor string) error {
	if strings.TrimSpace(actor) == "" {
		return fmt.Errorf("%w: actor is required", shared.ErrValidation)
	}
	return nil
}
