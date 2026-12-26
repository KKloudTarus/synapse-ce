package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	projectuc "github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

type projectAnalysisServiceStub struct {
	projectService
	latest projectuc.LatestAnalysis
	err    error
}

func (s projectAnalysisServiceStub) LatestAnalysis(context.Context, shared.ID, string, string) (projectuc.LatestAnalysis, error) {
	return s.latest, s.err
}

type dummyRulesStub struct {
	rulesService
}

func (s dummyRulesStub) Get(context.Context, rule.Key) (rule.Rule, error) {
	return rule.Rule{}, shared.ErrNotFound
}

type coverageStartStub struct {
	projectService
	received *measure.CoverageReport
}

type deleteProjectStub struct {
	projectService
	actor, key string
	tenant     shared.ID
	err        error
}

func (s *deleteProjectStub) Delete(_ context.Context, actor string, tenant shared.ID, key string) error {
	s.actor, s.tenant, s.key = actor, tenant, key
	return s.err
}

func (s *coverageStartStub) StartAnalysis(_ context.Context, _ string, _ shared.ID, _ string, coverage *measure.CoverageReport) (ports.ScanJob, error) {
	s.received = coverage
	return ports.ScanJob{ID: "job-1"}, nil
}

func TestDeleteProject(t *testing.T) {
	stub := &deleteProjectStub{}
	rt := &Router{log: discardLog(), projects: stub}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/project", nil)
	req.SetPathValue("key", "project")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant"}))
	rec := httptest.NewRecorder()

	rt.deleteProject(rec, req)

	if rec.Code != http.StatusNoContent || stub.actor != "alice" || stub.tenant != "tenant" || stub.key != "project" {
		t.Fatalf("code=%d stub=%+v body=%s", rec.Code, stub, rec.Body.String())
	}
}

func TestParseCoverageUpload(t *testing.T) {
	for _, data := range []string{
		"SF:a.go\nDA:1,1\nend_of_record\n",
		`<coverage><packages><package><classes><class filename="a.go"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`,
		`<report><package name="pkg"><sourcefile name="A.java"><line nr="1" mi="0" ci="1"/></sourcefile></package></report>`,
	} {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("coverage", "coverage")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/", &body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		report, err := parseCoverageUpload(httptest.NewRecorder(), req)
		if err != nil || report == nil || report.TotalLines != 1 {
			t.Fatalf("report=%+v err=%v", report, err)
		}
	}
}

func TestStartProjectAnalysisRejectsInvalidCoverage(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("coverage", "coverage")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("not a report"))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	stub := &coverageStartStub{}
	rt := &Router{log: discardLog(), projects: stub}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/project/analyses", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.SetPathValue("key", "project")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant"}))
	rec := httptest.NewRecorder()
	rt.startProjectAnalysis(rec, req)
	if rec.Code != http.StatusBadRequest || stub.received != nil {
		t.Fatalf("code=%d coverage=%+v body=%s", rec.Code, stub.received, rec.Body.String())
	}
}

func TestStartProjectAnalysisKeepsEmptyPostCompatible(t *testing.T) {
	stub := &coverageStartStub{}
	rt := &Router{log: discardLog(), projects: stub}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/project/analyses", nil)
	req.SetPathValue("key", "project")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant"}))
	rec := httptest.NewRecorder()
	rt.startProjectAnalysis(rec, req)
	if rec.Code != http.StatusAccepted || stub.received != nil {
		t.Fatalf("code=%d coverage=%+v body=%s", rec.Code, stub.received, rec.Body.String())
	}
}

func TestProjectAnalysisJobHidesInternalEngagement(t *testing.T) {
	data, err := json.Marshal(projectAnalysisJob(ports.ScanJob{ID: "job-1", EngagementID: "hidden-engagement"}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "engagement") {
		t.Fatalf("Project analysis response leaked hidden engagement: %s", data)
	}
}

func TestLatestProjectAnalysisHidesInternalEngagementAndDiffText(t *testing.T) {
	const topLevelID = "hidden-top-level-engagement"
	const codeQualityID = "hidden-code-quality-engagement"
	data := []byte(`{
		"future_root":"keep-root",
		"file_changes":[{"status":"modified","old_path":".env","new_path":".env","hunks":[{"rows":[{"kind":"removed","old_line":1,"text":"PASSWORD=hidden-diff-text"}]}]}],
		"findings":[{"Title":"top-level finding","EngagementID":"hidden-top-level-engagement","future_finding":"keep-top"}],
		"code_quality":{"future_report":"keep-report","findings":[{"Title":"quality finding","engagement_id":"hidden-code-quality-engagement","future_finding":"keep-quality"}]}
	}`)
	rt := &Router{log: discardLog(), projects: projectAnalysisServiceStub{latest: projectuc.LatestAnalysis{Analysis: projectanalysis.Analysis{ID: "job-1"}, Result: data}}, rules: dummyRulesStub{}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/project/analysis", nil)
	req.SetPathValue("key", "project")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant-a"}))
	rec := httptest.NewRecorder()

	rt.latestProjectAnalysis(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{topLevelID, codeQualityID, "hidden-diff-text", "file_changes", "EngagementID", "engagement_id", "engagementId"} {
		if strings.Contains(body, secret) {
			t.Fatalf("project analysis leaked %q: %s", secret, body)
		}
	}
	for _, kept := range []string{"keep-root", "keep-top", "keep-report", "keep-quality", "top-level finding", "quality finding"} {
		if !strings.Contains(body, kept) {
			t.Fatalf("project analysis dropped %q: %s", kept, body)
		}
	}
}

func TestLatestProjectAnalysisRejectsMalformedCache(t *testing.T) {
	rt := &Router{log: discardLog(), projects: projectAnalysisServiceStub{latest: projectuc.LatestAnalysis{Analysis: projectanalysis.Analysis{ID: "job-1"}, Result: []byte(`{"findings":"not-an-array","secret":"must-not-leak"}`)}}, rules: dummyRulesStub{}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/project/analysis", nil)
	req.SetPathValue("key", "project")
	rec := httptest.NewRecorder()

	rt.latestProjectAnalysis(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "must-not-leak") {
		t.Fatalf("malformed cache leaked payload: %s", rec.Body.String())
	}
}

func TestProjectAnalysisPageParams(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/p/analyses?limit=10&before_created_at=2026-07-17T00:00:00Z&before_id=a1", nil)
	limit, before, id, err := projectAnalysisPageParams(req)
	if err != nil || limit != 10 || before.IsZero() || id != "a1" {
		t.Fatalf("limit=%d before=%v id=%q err=%v", limit, before, id, err)
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=nope", "?before_id=a1", "?before_created_at=nope&before_id=a1"} {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/p/analyses"+query, nil)
		if _, _, _, err := projectAnalysisPageParams(req); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("query %q error=%v, want validation", query, err)
		}
	}
}

func TestProjectHandlers(t *testing.T) {
	svc := projectuc.NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), fixedClock{t: time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)}, engIDs{}, &fakeAudit{}, true)
	rt := &Router{log: discardLog(), projects: svc}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects", strings.NewReader(`{"name":"Synapse","key":"synapse","source_binding":{"Kind":"local","Value":"/repo"}}`))
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant-a"}))
	rec := httptest.NewRecorder()
	rt.createProject(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: code=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/synapse", nil)
	req.SetPathValue("key", "synapse")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant-a"}))
	rec = httptest.NewRecorder()
	rt.getProject(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	// Projects serialize in snake_case, like every other resource.
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["key"] != "synapse" {
		t.Fatalf("body=%v err=%v", body, err)
	}
	for _, legacy := range []string{"ID", "TenantID", "Key", "SourceBinding", "Audit"} {
		if _, ok := body[legacy]; ok {
			t.Errorf("response still carries the Go field name %q", legacy)
		}
	}
	for _, key := range []string{"id", "tenant_id", "name", "source_binding", "created_at", "updated_at"} {
		if _, ok := body[key]; !ok {
			t.Errorf("response is missing %q: %v", key, body)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/synapse", nil)
	req.SetPathValue("key", "synapse")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "bob", TenantID: "tenant-b"}))
	rec = httptest.NewRecorder()
	rt.getProject(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant: got %d, want 404", rec.Code)
	}
}

type branchesStub struct {
	projectService
	branches []projectanalysis.BranchInfo
}

func (s branchesStub) Branches(context.Context, shared.ID, string) ([]projectanalysis.BranchInfo, error) {
	return s.branches, nil
}

func TestListProjectBranchesReturnsNameAndKind(t *testing.T) {
	rt := &Router{log: discardLog(), projects: branchesStub{branches: []projectanalysis.BranchInfo{
		{Name: "feature/x", Kind: projectanalysis.BranchShortLived},
		{Name: "main", Kind: projectanalysis.BranchLongLived},
	}}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/app/branches", nil)
	req.SetPathValue("key", "app")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant"}))
	rec := httptest.NewRecorder()

	rt.listProjectBranches(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got projectBranchesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Branches) != 2 || got.Branches[0].Name != "feature/x" || got.Branches[0].Kind != projectanalysis.BranchShortLived ||
		got.Branches[1].Name != "main" || got.Branches[1].Kind != projectanalysis.BranchLongLived {
		t.Fatalf("branches = %+v", got.Branches)
	}
}

func TestListProjectBranchesEmptyRendersEmptyArray(t *testing.T) {
	rt := &Router{log: discardLog(), projects: branchesStub{branches: nil}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/app/branches", nil)
	req.SetPathValue("key", "app")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant"}))
	rec := httptest.NewRecorder()

	rt.listProjectBranches(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"branches":[]}`+"\n" {
		t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
	}
}
