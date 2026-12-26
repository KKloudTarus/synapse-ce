package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/coverage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	projectuc "github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

type projectService interface {
	Create(context.Context, projectuc.CreateInput) (*project.Project, error)
	CreateFromArchive(context.Context, projectuc.CreateInput, string, io.Reader) (*project.Project, error)
	List(context.Context, shared.ID) ([]*project.Project, error)
	ListSummaries(context.Context, shared.ID) ([]projectuc.ProjectSummary, error)
	Get(context.Context, shared.ID, string) (*project.Project, error)
	// DeletionBlockedReason answers why Delete would refuse, "" when it would not, so the single
	// project read can tell the console before the operator clicks.
	DeletionBlockedReason(context.Context, shared.ID, shared.ID) string
	Delete(context.Context, string, shared.ID, string) error
	AssignGate(context.Context, string, shared.ID, string, string) (*project.Project, error)
	SetPullRequestDecoration(context.Context, string, shared.ID, string, bool) (*project.Project, error)
	StartAnalysis(context.Context, string, shared.ID, string, *measure.CoverageReport) (ports.ScanJob, error)
	StartSourceScan(context.Context, string, shared.ID, string, string) (ports.ScanJob, error)
	SourceContext(context.Context, shared.ID, string) (projectuc.SourceContext, error)
	SourceScanJob(context.Context, shared.ID, string, string) (ports.ScanJob, error)
	ImportAnalysis(context.Context, shared.ID, string, projectuc.ImportAnalysisInput) (projectanalysis.Analysis, error)
	AnalysisStatus(context.Context, shared.ID, string) (ports.ScanJob, error)
	LatestAnalysis(context.Context, shared.ID, string, string) (projectuc.LatestAnalysis, error)
	ProjectDependencyGraph(context.Context, shared.ID, string) (projectuc.DependencyGraph, error)
	ExportProjectDependencySubtree(context.Context, shared.ID, string, string) ([]byte, string, error)
	Overview(context.Context, shared.ID, string, string) (projectuc.Overview, error)
	GetMeasures(context.Context, string, string, string, string, []string, int, string) (projectuc.ProjectMeasureResponse, error)
	GetBehavioralHotspots(context.Context, shared.ID, string, string, string, int) (projectuc.BehavioralHotspotsResponse, error)
	ListAnalyses(context.Context, shared.ID, string, string, int, time.Time, shared.ID) ([]projectanalysis.Analysis, bool, error)
	Branches(context.Context, shared.ID, string) ([]projectanalysis.BranchInfo, error)
	GetAnalysis(context.Context, shared.ID, string, string) (projectanalysis.Analysis, error)
	ListCodeFiles(context.Context, shared.ID, string, string) ([]projectuc.CodeFile, projectanalysis.SourceCapabilities, error)
	ListCodeFilesWithFilter(context.Context, shared.ID, string, string, projectuc.CodeFileFilter) ([]projectuc.CodeFile, projectanalysis.SourceCapabilities, error)
	ReadCodeFile(context.Context, shared.ID, string, string, string, int, int) (projectuc.CodeFileView, projectanalysis.SourceCapabilities, error)
	ReadCodeDiff(context.Context, shared.ID, string, string, string, string, int) (projectuc.CodeDiffView, projectanalysis.SourceCapabilities, error)
	ListHotspots(context.Context, shared.ID, string, hotspot.ListFilter) (hotspot.Page, error)
	GetHotspot(context.Context, shared.ID, string, shared.ID) (hotspot.Hotspot, error)
	TransitionHotspot(context.Context, string, shared.ID, string, shared.ID, hotspot.Status, string, int) (hotspot.Hotspot, hotspot.ReviewEvent, error)
	HotspotHistory(context.Context, shared.ID, string, shared.ID) ([]hotspot.ReviewEvent, error)
	ListIssues(context.Context, shared.ID, string, string, issue.ListFilter) (issue.Page, error)
	GetIssue(context.Context, shared.ID, string, shared.ID) (issue.Issue, error)
	TransitionIssue(context.Context, string, shared.ID, string, shared.ID, issue.Status, string, int) (issue.Issue, issue.ReviewEvent, error)
	IssueHistory(context.Context, shared.ID, string, shared.ID) ([]issue.ReviewEvent, error)
}

func (rt *Router) SetProjects(s projectService) { rt.projects = s }

type createProjectRequest struct {
	Name                 string                `json:"name"`
	Key                  string                `json:"key"`
	SourceBinding        project.SourceBinding `json:"source_binding"`
	DefaultProfileByLang map[string]string     `json:"default_profile_by_lang"`
	GateID               string                `json:"gate_id"`
}

func (rt *Router) createProject(w http.ResponseWriter, r *http.Request) {
	in := projectuc.CreateInput{TenantID: shared.ID(TenantFrom(r.Context())), CreatedBy: PrincipalFrom(r.Context())}
	var (
		p   *project.Project
		err error
	)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		// Keep the archive cap at 512 MiB while allowing multipart headers and fields.
		r.Body = http.MaxBytesReader(w, r.Body, (512<<20)+(1<<20))
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid or oversized archive upload"})
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		f, h, ferr := r.FormFile("archive")
		if ferr != nil {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: "archive file is required"})
			return
		}
		defer func() { _ = f.Close() }()
		in.Name, in.Key, in.GateID = r.FormValue("name"), r.FormValue("key"), r.FormValue("gate_id")
		p, err = rt.projects.CreateFromArchive(r.Context(), in, h.Filename, f)
	} else {
		var req createProjectRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid json body"})
			return
		}
		in.Name, in.Key, in.SourceBinding = req.Name, req.Key, req.SourceBinding
		in.DefaultProfileByLang, in.GateID = req.DefaultProfileByLang, req.GateID
		p, err = rt.projects.Create(r.Context(), in)
	}
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusCreated, toProjectView(p, ""))
}

type projectSummaryAnalysisResponse struct {
	ID           string                       `json:"id"`
	CreatedAt    time.Time                    `json:"created_at"`
	Origin       projectanalysis.Origin       `json:"origin"`
	SourceCommit string                       `json:"source_commit,omitempty"`
	GatePassed   bool                         `json:"gate_passed"`
	GateStatus   projectuc.OverviewGateStatus `json:"gate_status"`
	GateInfo     projectanalysis.GateInfo     `json:"gate_info"`
	Issues       projectanalysis.Counts       `json:"issues"`
	// QualityCounts holds the stored vulnerabilities, bugs and code smells. It is null when they are not
	// all stored.
	QualityCounts map[rating.Dimension]int `json:"quality_counts"`
	NewIssues     int                      `json:"new_issues"`
	Rating        struct {
		Security        string `json:"security"`
		Reliability     string `json:"reliability"`
		Maintainability string `json:"maintainability"`
	} `json:"rating"`
}

type projectSummaryJobResponse struct {
	ID         string           `json:"id"`
	Status     ports.ScanStatus `json:"status"`
	Stage      string           `json:"stage"`
	Progress   int              `json:"progress"`
	Error      string           `json:"error,omitempty"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
}

type projectSummaryResponse struct {
	ID                   string                          `json:"id"`
	TenantID             string                          `json:"tenant_id"`
	Name                 string                          `json:"name"`
	Key                  string                          `json:"key"`
	SourceBinding        project.SourceBinding           `json:"source_binding"`
	DefaultProfileByLang map[string]string               `json:"default_profile_by_lang"`
	GateID               string                          `json:"gate_id,omitempty"`
	CreatedAt            time.Time                       `json:"created_at"`
	UpdatedAt            time.Time                       `json:"updated_at"`
	LatestAnalysis       *projectSummaryAnalysisResponse `json:"latest_analysis"`
	LatestJob            *projectSummaryJobResponse      `json:"latest_job"`
}

func qualityCounts(types map[rule.Type]int) map[rating.Dimension]int {
	if types == nil {
		return nil
	}
	return map[rating.Dimension]int{
		rating.Security:        types[rule.TypeVulnerability],
		rating.Reliability:     types[rule.TypeBug],
		rating.Maintainability: types[rule.TypeCodeSmell],
	}
}

func (rt *Router) listProjects(w http.ResponseWriter, r *http.Request) {
	list, err := rt.projects.ListSummaries(r.Context(), shared.ID(TenantFrom(r.Context())))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	out := make([]projectSummaryResponse, len(list))
	for i, summary := range list {
		p := summary.Project
		view := toProjectView(p, "")
		out[i] = projectSummaryResponse{
			ID: view.ID, TenantID: view.TenantID, Name: view.Name, Key: view.Key,
			SourceBinding: view.SourceBinding, DefaultProfileByLang: view.DefaultProfileByLang,
			GateID: view.GateID, CreatedAt: view.CreatedAt, UpdatedAt: view.UpdatedAt,
		}
		if summary.LatestAnalysis != nil {
			analysis := summary.LatestAnalysis
			origin := analysis.Origin
			if !origin.Valid() {
				origin = projectanalysis.OriginServer
			}
			out[i].LatestAnalysis = &projectSummaryAnalysisResponse{
				ID: analysis.ID, CreatedAt: analysis.CreatedAt, Origin: origin, SourceCommit: analysis.SourceCommit,
				GatePassed: analysis.Gate.Passed, GateInfo: analysis.GateInfo, Issues: analysis.Issues,
				GateStatus:    projectuc.OverviewGateStatusFor(analysis.Gate),
				QualityCounts: qualityCounts(summary.IssueTypes),
				NewIssues:     analysis.NewCode.Counts.Total,
				Rating: struct {
					Security        string `json:"security"`
					Reliability     string `json:"reliability"`
					Maintainability string `json:"maintainability"`
				}{Security: string(analysis.Rating.Security), Reliability: string(projectuc.SupportedRatingGrade(analysis.Rating, rating.Reliability, analysis.Rating.Reliability)), Maintainability: string(projectuc.SupportedRatingGrade(analysis.Rating, rating.Maintainability, analysis.Rating.Maintainability))},
			}
		}
		if summary.LatestJob != nil {
			job := summary.LatestJob
			out[i].LatestJob = &projectSummaryJobResponse{ID: job.ID, Status: job.Status, Stage: job.Stage, Progress: job.Progress, Error: job.Error, StartedAt: job.StartedAt, FinishedAt: job.FinishedAt}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (rt *Router) getProject(w http.ResponseWriter, r *http.Request) {
	tenant := shared.ID(TenantFrom(r.Context()))
	p, err := rt.projects.Get(r.Context(), tenant, r.PathValue("key"))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectView(p, rt.projects.DeletionBlockedReason(r.Context(), tenant, p.ID)))
}

func (rt *Router) deleteProject(w http.ResponseWriter, r *http.Request) {
	if err := rt.projects.Delete(r.Context(), PrincipalFrom(r.Context()), shared.ID(TenantFrom(r.Context())), r.PathValue("key")); err != nil {
		writeError(w, rt.log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Router) assignProjectGate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		GateID string `json:"gate_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid json body"})
		return
	}
	p, err := rt.projects.AssignGate(r.Context(), PrincipalFrom(r.Context()), shared.ID(TenantFrom(r.Context())), r.PathValue("key"), body.GateID)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectView(p, ""))
}

func (rt *Router) setProjectDecoration(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid json body"})
		return
	}
	p, err := rt.projects.SetPullRequestDecoration(r.Context(), PrincipalFrom(r.Context()), shared.ID(TenantFrom(r.Context())), r.PathValue("key"), body.Enabled)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectView(p, ""))
}

type projectAnalysisJobResponse struct {
	ID          string                 `json:"id"`
	Target      string                 `json:"target"`
	Kind        string                 `json:"kind"`
	Status      ports.ScanStatus       `json:"status"`
	Stage       string                 `json:"stage"`
	Progress    int                    `json:"progress"`
	Error       string                 `json:"error,omitempty"`
	StartedAt   time.Time              `json:"started_at"`
	FinishedAt  *time.Time             `json:"finished_at,omitempty"`
	DebugEvents []ports.ScanDebugEvent `json:"debug_events"`
}

func projectAnalysisJob(job ports.ScanJob) projectAnalysisJobResponse {
	return projectAnalysisJobResponse{
		ID: job.ID, Target: job.Target, Kind: job.Kind, Status: job.Status,
		Stage: job.Stage, Progress: job.Progress, Error: job.Error,
		StartedAt: job.StartedAt, FinishedAt: job.FinishedAt, DebugEvents: job.DebugEvents,
	}
}

const maxCoverageUploadBytes = 16 << 20

func (rt *Router) startProjectAnalysis(w http.ResponseWriter, r *http.Request) {
	coverage, err := parseCoverageUpload(w, r)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	job, err := rt.projects.StartAnalysis(r.Context(), PrincipalFrom(r.Context()), shared.ID(TenantFrom(r.Context())), r.PathValue("key"), coverage)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusAccepted, projectAnalysisJob(job))
}

func parseCoverageUpload(w http.ResponseWriter, r *http.Request) (*measure.CoverageReport, error) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		return nil, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCoverageUploadBytes+(1<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return nil, fmt.Errorf("%w: invalid or oversized coverage upload", shared.ErrValidation)
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, _, err := r.FormFile("coverage")
	if err != nil {
		return nil, fmt.Errorf("%w: coverage file is required", shared.ErrValidation)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxCoverageUploadBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxCoverageUploadBytes {
		return nil, fmt.Errorf("%w: coverage file is empty or oversized", shared.ErrValidation)
	}
	report, _, err := coverage.ParseBytes(data)
	if err != nil || report.TotalLines == 0 {
		return nil, fmt.Errorf("%w: invalid coverage report", shared.ErrValidation)
	}
	return &report, nil
}

func (rt *Router) projectAnalysisStatus(w http.ResponseWriter, r *http.Request) {
	job, err := rt.projects.AnalysisStatus(r.Context(), shared.ID(TenantFrom(r.Context())), r.PathValue("key"))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	writeJSON(w, http.StatusOK, projectAnalysisJob(job))
}

func (rt *Router) latestProjectAnalysis(w http.ResponseWriter, r *http.Request) {
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	latest, err := rt.projects.LatestAnalysis(r.Context(), shared.ID(TenantFrom(r.Context())), r.PathValue("key"), branch)
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	data, err := rt.sanitizeProjectAnalysisResult(r.Context(), latest.Result)
	if err != nil {
		writeError(w, rt.log, fmt.Errorf("sanitize project analysis: %w", err))
		return
	}
	var result json.RawMessage = data
	writeJSON(w, http.StatusOK, struct {
		Analysis projectAnalysisResponse `json:"analysis"`
		Result   json.RawMessage         `json:"result"`
	}{Analysis: projectAnalysisDTO(latest.Analysis), Result: result})
}

type projectBranchesResponse struct {
	Branches []projectanalysis.BranchInfo `json:"branches"`
}

func (rt *Router) listProjectBranches(w http.ResponseWriter, r *http.Request) {
	branches, err := rt.projects.Branches(r.Context(), shared.ID(TenantFrom(r.Context())), r.PathValue("key"))
	if err != nil {
		writeError(w, rt.log, err)
		return
	}
	if branches == nil {
		branches = []projectanalysis.BranchInfo{}
	}
	writeJSON(w, http.StatusOK, projectBranchesResponse{Branches: branches})
}

func (rt *Router) sanitizeProjectAnalysisResult(ctx context.Context, data []byte) ([]byte, error) {
	var result map[string]json.RawMessage
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("analysis result must be an object")
	}
	// The diff route decides which text of a change a viewer may read.
	delete(result, "file_changes")
	if err := rt.filterFindings(ctx, result, "findings"); err != nil {
		return nil, err
	}
	if raw, ok := result["code_quality"]; ok && !bytes.Equal(raw, []byte("null")) {
		var report map[string]json.RawMessage
		if err := json.Unmarshal(raw, &report); err != nil {
			return nil, fmt.Errorf("decode code_quality: %w", err)
		}
		if report == nil {
			return nil, fmt.Errorf("code_quality must be an object")
		}
		if err := rt.filterFindings(ctx, report, "findings"); err != nil {
			return nil, fmt.Errorf("sanitize code_quality: %w", err)
		}
		encoded, err := json.Marshal(report)
		if err != nil {
			return nil, fmt.Errorf("encode code_quality: %w", err)
		}
		result["code_quality"] = encoded
	}
	return json.Marshal(result)
}

func (rt *Router) filterFindings(ctx context.Context, object map[string]json.RawMessage, key string) error {
	raw, ok := object[key]
	if !ok || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var findings []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &findings); err != nil {
		return fmt.Errorf("decode %s: %w", key, err)
	}
	filtered := make([]map[string]json.RawMessage, 0, len(findings))
	for _, finding := range findings {
		if finding == nil {
			return fmt.Errorf("%s contains a non-object finding", key)
		}
		delete(finding, "EngagementID")
		delete(finding, "engagement_id")
		delete(finding, "engagementId")

		isHotspot := false
		if rt.rules == nil {
			return fmt.Errorf("rule catalog not configured")
		}
		if ruleKeyRaw, ok := finding["RuleKey"]; ok {
			var ruleKey string
			_ = json.Unmarshal(ruleKeyRaw, &ruleKey)
			if key := rule.Key(strings.TrimSpace(ruleKey)); key != "" {
				catalogRule, err := rt.rules.Get(ctx, key)
				if err != nil {
					if !errors.Is(err, shared.ErrNotFound) {
						return err
					}
				} else if catalogRule.Type == rule.TypeSecurityHotspot {
					isHotspot = true
				}
			}
		} else if ruleKeyRaw, ok := finding["rule_key"]; ok {
			var ruleKey string
			_ = json.Unmarshal(ruleKeyRaw, &ruleKey)
			if key := rule.Key(strings.TrimSpace(ruleKey)); key != "" {
				catalogRule, err := rt.rules.Get(ctx, key)
				if err != nil {
					if !errors.Is(err, shared.ErrNotFound) {
						return err
					}
				} else if catalogRule.Type == rule.TypeSecurityHotspot {
					isHotspot = true
				}
			}
		}

		if !isHotspot {
			filtered = append(filtered, finding)
		}
	}
	encoded, err := json.Marshal(filtered)
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	object[key] = encoded
	return nil
}
