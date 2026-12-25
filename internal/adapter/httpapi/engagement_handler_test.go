package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// engRepoFake is an in-test engagement repository – adapter tests stay free of
// infrastructure imports (see the note in aup_test.go).
type engRepoFake struct {
	data map[shared.ID]*engdom.Engagement
}

func newEngRepoFake() *engRepoFake { return &engRepoFake{data: map[shared.ID]*engdom.Engagement{}} }

func (r *engRepoFake) Create(_ context.Context, e *engdom.Engagement) error {
	r.data[e.ID] = e
	return nil
}
func (r *engRepoFake) Update(_ context.Context, e *engdom.Engagement) error {
	if _, ok := r.data[e.ID]; !ok {
		return shared.ErrNotFound
	}
	r.data[e.ID] = e
	return nil
}
func (r *engRepoFake) Delete(_ context.Context, id shared.ID) error {
	delete(r.data, id)
	return nil
}
func (r *engRepoFake) GetByID(_ context.Context, id shared.ID) (*engdom.Engagement, error) {
	e, ok := r.data[id]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return e, nil
}
func (r *engRepoFake) GetByIDInTenant(_ context.Context, tenantID, id shared.ID) (*engdom.Engagement, error) {
	e, ok := r.data[id]
	if !ok {
		return nil, shared.ErrNotFound
	}
	if !tenantID.IsZero() && e.TenantID != tenantID {
		return nil, shared.ErrNotFound // cross-tenant – do not reveal existence
	}
	return e, nil
}
func (r *engRepoFake) GetByProjectID(_ context.Context, tenantID, projectID shared.ID) (*engdom.Engagement, error) {
	for _, e := range r.data {
		if e.ProjectID == projectID && (tenantID.IsZero() || e.TenantID == tenantID) {
			return e, nil
		}
	}
	return nil, shared.ErrNotFound
}
func (r *engRepoFake) GetByHostAssetID(_ context.Context, tenantID, assetID shared.ID) (*engdom.Engagement, error) {
	for _, e := range r.data {
		if !assetID.IsZero() && e.HostAssetID == assetID && (tenantID.IsZero() || e.TenantID == tenantID) {
			return e, nil
		}
	}
	return nil, shared.ErrNotFound
}
func (r *engRepoFake) ProjectContexts(_ context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]*engdom.Engagement, error) {
	out := map[shared.ID]*engdom.Engagement{}
	for _, id := range projectIDs {
		if e, err := r.GetByProjectID(context.Background(), tenantID, id); err == nil {
			out[id] = e
		}
	}
	return out, nil
}
func (r *engRepoFake) List(context.Context, shared.ID) ([]*engdom.Engagement, error) {
	out := make([]*engdom.Engagement, 0, len(r.data))
	for _, e := range r.data {
		if !e.Internal() {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

type engIDs struct{}

func (engIDs) NewID() shared.ID { return shared.ID("eng-1") }

type sourceStoreHTTPFake struct {
	item sourcepackage.Package
	data []byte
}

func (s *sourceStoreHTTPFake) Save(_ context.Context, tenantID, engagementID shared.ID, filename, actor string, createdAt time.Time, size int64, sha256hex string, src io.Reader) (sourcepackage.Package, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return sourcepackage.Package{}, err
	}
	s.data = data
	s.item = sourcepackage.Package{
		TenantID: tenantID, EngagementID: engagementID, Filename: filename, Size: size,
		SHA256: sha256hex, CreatedBy: actor, CreatedAt: createdAt, Locator: "source-locator",
	}
	return s.item, nil
}

func (s *sourceStoreHTTPFake) Get(context.Context, shared.ID, shared.ID) (sourcepackage.Package, error) {
	return s.item, nil
}

func (*sourceStoreHTTPFake) Delete(context.Context, shared.ID, shared.ID) error { return nil }

func (*sourceStoreHTTPFake) Materialize(context.Context, string) (string, sourcepackage.Package, func() error, error) {
	return "", sourcepackage.Package{}, nil, shared.ErrNotFound
}

// newEngRouter wires a Router with only the engagement service (the E1 handlers
// touch rt.eng + rt.log), seeded with one in-scope engagement "eng-1".
func newEngRouter(t *testing.T) (*Router, *engRepoFake, *fakeAudit) {
	t.Helper()
	repo := newEngRepoFake()
	audit := &fakeAudit{}
	svc := enguc.NewService(repo, fixedClock{t: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}, engIDs{}, audit)
	if _, err := svc.Create(context.Background(), enguc.CreateInput{
		Name:    "Acme",
		Client:  "Acme",
		InScope: []engdom.Target{{Kind: engdom.TargetDomain, Value: "app.acme.io"}},
	}); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	return &Router{log: discardLog(), eng: svc}, repo, audit
}

// engCall invokes a handler against engagement "eng-1" with a JSON body.
func engCall(h http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/engagements/eng-1", strings.NewReader(body))
	req.SetPathValue("id", "eng-1")
	req = asOperator(req)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func auditHas(a *fakeAudit, action string) bool {
	for _, e := range a.entries {
		if e.Action == action {
			return true
		}
	}
	return false
}

// TestWithEngTenantIsolatesChildRoutes proves the single chokepoint that tenant-isolates every
// /engagements/{id}/… child route (PR5c): a cross-tenant caller gets 404 and the wrapped child
// handler NEVER runs (so no child resource – findings, evidence, recon, agent data – is read or
// written cross-tenant, and existence is not revealed); same-tenant and zero-tenant callers pass
// through. This is what makes the "every child read/mutation is tenant-scoped" claim hold without
// trusting each of ~30 handlers to remember the check.
func TestWithEngTenantIsolatesChildRoutes(t *testing.T) {
	repo := newEngRepoFake()
	svc := enguc.NewService(repo, fixedClock{t: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}, engIDs{}, &fakeAudit{})
	if _, err := svc.Create(context.Background(), enguc.CreateInput{TenantID: "tenant-A", Name: "Acme", Client: "Acme"}); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	rt := &Router{log: discardLog(), eng: svc}

	called := false
	stub := func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(299) }
	wrapped := rt.withEngTenant(stub)

	call := func(id, tenant string) (int, bool) {
		called = false
		req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/"+id+"/findings", nil)
		req.SetPathValue("id", id)
		req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "u", TenantID: tenant}))
		rec := httptest.NewRecorder()
		wrapped(rec, req)
		return rec.Code, called
	}

	// Cross-tenant: 404, and the child handler must NOT run.
	if code, ran := call("eng-1", "tenant-B"); code != http.StatusNotFound || ran {
		t.Errorf("cross-tenant: want 404 + child NOT called, got code=%d called=%v", code, ran)
	}
	// Same tenant: pass through to the child handler.
	if code, ran := call("eng-1", "tenant-A"); code != 299 || !ran {
		t.Errorf("same-tenant: want passthrough (299) + child called, got code=%d called=%v", code, ran)
	}
	// Zero tenant (single-tenant / default-tenant admin): sees any engagement.
	if code, ran := call("eng-1", ""); code != 299 || !ran {
		t.Errorf("zero-tenant: want passthrough (299) + child called, got code=%d called=%v", code, ran)
	}
	// Unknown engagement: 404, child never runs.
	if code, ran := call("nope", "tenant-A"); code != http.StatusNotFound || ran {
		t.Errorf("unknown engagement: want 404 + child NOT called, got code=%d called=%v", code, ran)
	}
}

func TestGetEngagementHandler(t *testing.T) {
	rt, _, _ := newEngRouter(t)
	rec := engCall(rt.getEngagement, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Engagements serialize in snake_case, like every other resource.
	if body["id"] != "eng-1" {
		t.Errorf("id = %v, want eng-1", body["id"])
	}
	for _, legacy := range []string{"ID", "TenantID", "Status", "Audit"} {
		if _, ok := body[legacy]; ok {
			t.Errorf("response still carries the Go field name %q", legacy)
		}
	}
	for _, key := range []string{"tenant_id", "name", "client", "status", "scope", "roe", "live_recon_enabled", "created_at", "updated_at"} {
		if _, ok := body[key]; !ok {
			t.Errorf("response is missing %q: %v", key, body)
		}
	}

	// Unknown id -> 404.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/nope", nil)
	req.SetPathValue("id", "nope")
	rec = httptest.NewRecorder()
	rt.getEngagement(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown id: want 404, got %d", rec.Code)
	}
}

func TestCreateEngagementMultipartSource(t *testing.T) {
	repo := newEngRepoFake()
	sources := &sourceStoreHTTPFake{}
	svc := enguc.NewService(repo, fixedClock{t: time.Date(2026, 8, 28, 0, 0, 0, 0, time.UTC)}, engIDs{}, &fakeAudit{})
	svc.SetSourceStore(sources)
	rt := &Router{log: discardLog(), eng: svc}

	archive := []byte("source archive")
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	metadata, err := writer.CreateFormField("metadata")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metadata.Write([]byte(`{"name":"Uploaded assessment","client":"Acme","in_scope":[],"out_of_scope":[]}`)); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("source", "source.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: "tenant-a"}))
	rec := httptest.NewRecorder()
	rt.createEngagement(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	created, err := repo.GetByID(context.Background(), "eng-1")
	if err != nil {
		t.Fatalf("created engagement: %v", err)
	}
	wantDigest := sha256.Sum256(archive)
	if !bytes.Equal(sources.data, archive) || sources.item.SHA256 != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("stored source = %+v bytes=%q", sources.item, sources.data)
	}
	if len(created.Scope.InScope) != 1 || created.Scope.InScope[0].Value != sources.item.Target() {
		t.Fatalf("uploaded source scope = %+v", created.Scope.InScope)
	}
}

func TestUpdateScopeHandler(t *testing.T) {
	rt, repo, audit := newEngRouter(t)
	rec := engCall(rt.updateScope, http.MethodPut, `{"in_scope":[{"kind":"cidr","value":"10.0.0.0/24"}],"out_of_scope":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("scope: code=%d body=%s", rec.Code, rec.Body.String())
	}
	got, _ := repo.GetByID(context.Background(), shared.ID("eng-1"))
	if len(got.Scope.InScope) != 1 || got.Scope.InScope[0].Kind != engdom.TargetCIDR {
		t.Errorf("scope not persisted: %+v", got.Scope)
	}
	if !auditHas(audit, "engagement.scope.update") {
		t.Error("scope update not audited")
	}

	if rec := engCall(rt.updateScope, http.MethodPut, `{"in_scope":[{"kind":"bogus","value":"x"}]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid kind: want 400, got %d", rec.Code)
	}
	if rec := engCall(rt.updateScope, http.MethodPut, `{`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid json: want 400, got %d", rec.Code)
	}
}

func TestTransitionHandler(t *testing.T) {
	rt, _, audit := newEngRouter(t)
	if rec := engCall(rt.transitionEngagement, http.MethodPatch, `{"status":"active"}`); rec.Code != http.StatusOK {
		t.Fatalf("activate: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !auditHas(audit, "engagement.transition") {
		t.Error("transition not audited")
	}
	// active -> draft is not a legal transition.
	if rec := engCall(rt.transitionEngagement, http.MethodPatch, `{"status":"draft"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("illegal transition: want 400, got %d", rec.Code)
	}
}

func TestSetWindowHandler(t *testing.T) {
	rt, _, _ := newEngRouter(t)
	if rec := engCall(rt.setAuthorizationWindow, http.MethodPut, `{"authorized_from":"2026-06-22T00:00:00Z","authorized_to":"2026-06-21T00:00:00Z"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("from after to: want 400, got %d", rec.Code)
	}
	if rec := engCall(rt.setAuthorizationWindow, http.MethodPut, `{"authorized_from":"not-a-time"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad timestamp: want 400, got %d", rec.Code)
	}
	if rec := engCall(rt.setAuthorizationWindow, http.MethodPut, `{"authorized_from":"2026-06-21T00:00:00Z","authorized_to":"2026-06-22T00:00:00Z","timezone":"UTC"}`); rec.Code != http.StatusOK {
		t.Errorf("valid window: want 200, got %d", rec.Code)
	}
}

func TestSetRoEHandler(t *testing.T) {
	rt, repo, audit := newEngRouter(t)
	rec := engCall(rt.setRoE, http.MethodPut, `{"allowed_tool_classes":["sca"],"blackouts":[{"from":"2026-06-21T00:00:00Z","to":"2026-06-21T06:00:00Z"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("roe: code=%d body=%s", rec.Code, rec.Body.String())
	}
	got, _ := repo.GetByID(context.Background(), shared.ID("eng-1"))
	if len(got.RoE.AllowedToolClasses) != 1 || len(got.RoE.Blackouts) != 1 {
		t.Errorf("roe not persisted: %+v", got.RoE)
	}
	if !auditHas(audit, "engagement.roe.update") {
		t.Error("roe update not audited")
	}
	if rec := engCall(rt.setRoE, http.MethodPut, `{"blackouts":[{"from":"nope","to":"nope"}]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad blackout timestamp: want 400, got %d", rec.Code)
	}
}

// TestTransitionRouteAcceptsDocumentedStatusPath covers the path clients and the guide document.
// PUT /api/v1/engagements/{id}/status answered 404 because the transition was only reachable as a
// PATCH on the engagement row; both spellings must now drive the same lifecycle change through the
// same authorization gate.
func TestTransitionRouteAcceptsDocumentedStatusPath(t *testing.T) {
	transition := func(t *testing.T, rt *Router, role, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctxAs(role))
		rec := httptest.NewRecorder()
		rt.routes().ServeHTTP(rec, req)
		return rec
	}
	cases := []struct {
		name           string
		method, path   string
		body           string
		role           string
		want           int
		wantTransition bool
	}{
		{"documented status path activates", http.MethodPut, "/api/v1/engagements/eng-1/status", `{"status":"active"}`, "consultant", http.StatusOK, true},
		{"row patch still activates", http.MethodPatch, "/api/v1/engagements/eng-1", `{"status":"active"}`, "consultant", http.StatusOK, true},
		{"illegal transition is rejected", http.MethodPut, "/api/v1/engagements/eng-1/status", `{"status":"bogus"}`, "consultant", http.StatusBadRequest, false},
		{"status path needs the operate capability", http.MethodPut, "/api/v1/engagements/eng-1/status", `{"status":"active"}`, "readonly", http.StatusForbidden, false},
		{"machine role is denied", http.MethodPut, "/api/v1/engagements/eng-1/status", `{"status":"active"}`, "agent", http.StatusForbidden, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rt, repo, audit := newEngRouter(t)
			rec := transition(t, rt, c.role, c.method, c.path, c.body)
			if rec.Code != c.want {
				t.Fatalf("%s %s = %d, want %d: %s", c.method, c.path, rec.Code, c.want, rec.Body.String())
			}
			got, err := repo.GetByID(context.Background(), "eng-1")
			if err != nil {
				t.Fatalf("read engagement: %v", err)
			}
			if c.wantTransition {
				if got.Status != engdom.StatusActive {
					t.Errorf("status = %q, want active", got.Status)
				}
				if !auditHas(audit, "engagement.transition") {
					t.Error("transition not audited")
				}
				return
			}
			if got.Status != engdom.StatusDraft {
				t.Errorf("a rejected call moved the engagement to %q", got.Status)
			}
		})
	}
}

type fakeEngSummaries struct {
	out map[shared.ID]ports.VulnerabilitySummary
	ids []shared.ID
}

func (f *fakeEngSummaries) SummarizeVulnerabilitiesByEngagements(ctx context.Context, ids []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	return f.SummarizeOpenFindingsByEngagements(ctx, ids)
}

func (f *fakeEngSummaries) SummarizeOpenFindingsByEngagements(_ context.Context, ids []shared.ID) (map[shared.ID]ports.VulnerabilitySummary, error) {
	f.ids = append([]shared.ID(nil), ids...)
	return f.out, nil
}

// TestListEngagementsCarriesFindingCountsAndLastScan: the list used to send rows the table could only
// render as "not reported" and "Created …". With the stores wired, every row carries its open
// finding counts and its latest scan in one batched read each; without them the fields are absent.
func TestListEngagementsCarriesFindingCountsAndLastScan(t *testing.T) {
	rt, _, _ := newEngRouter(t)
	list := func() []map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements", nil)
		rec := httptest.NewRecorder()
		rt.listEngagements(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list: code=%d body=%s", rec.Code, rec.Body.String())
		}
		var rows []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("rows = %d, want 1", len(rows))
		}
		return rows
	}

	bare := list()[0]
	for _, key := range []string{"findings_count", "last_scan_date", "last_scan_status", "last_scan_stage"} {
		if _, ok := bare[key]; ok {
			t.Errorf("unwired list carries %q: %v", key, bare)
		}
	}

	summaries := &fakeEngSummaries{out: map[shared.ID]ports.VulnerabilitySummary{"eng-1": {Total: 6, Critical: 1, High: 2, Medium: 3}}}
	rt.SetFindingSummaries(summaries)
	jobs := memory.NewScanJobStore()
	finished := time.Date(2026, 9, 5, 10, 0, 0, 0, time.UTC)
	if err := jobs.CreateRunning(context.Background(), ports.ScanJob{ID: "job-1", EngagementID: "eng-1", Kind: "sbom", Status: ports.ScanSucceeded, StartedAt: finished.Add(-time.Minute), FinishedAt: &finished}); err != nil {
		t.Fatal(err)
	}
	rt.SetScanJobs(jobs)

	row := list()[0]
	if len(summaries.ids) != 1 || summaries.ids[0] != "eng-1" {
		t.Fatalf("summary read asked for %v, want the listed engagement once", summaries.ids)
	}
	counts, _ := row["findings_count"].(map[string]any)
	if counts["total"] != float64(6) || counts["critical"] != float64(1) || counts["high"] != float64(2) || counts["medium"] != float64(3) {
		t.Fatalf("findings_count = %v", row["findings_count"])
	}
	if row["last_scan_status"] != "succeeded" {
		t.Fatalf("last_scan_status = %v", row["last_scan_status"])
	}
	if got, _ := row["last_scan_date"].(string); !strings.HasPrefix(got, "2026-09-05T10:00:00") {
		t.Fatalf("last_scan_date = %v, want the job's finish time", row["last_scan_date"])
	}
	if _, ok := row["last_scan_stage"]; ok {
		t.Fatalf("a job without a recorded stage carries last_scan_stage: %v", row["last_scan_stage"])
	}
}

// TestListEngagementsCarriesLastScanStage: an admitted job is status running with stage "queued"
// until a worker claims it. The list must carry the stage so the console can show waiting rather
// than execution, and must follow the recorded stage once the worker reports one.
func TestListEngagementsCarriesLastScanStage(t *testing.T) {
	rt, _, _ := newEngRouter(t)
	jobs := memory.NewScanJobStore()
	admitted := time.Date(2026, 9, 5, 9, 0, 0, 0, time.UTC)
	job := ports.ScanJob{ID: "job-q", EngagementID: "eng-1", Kind: "sbom", Status: ports.ScanRunning, Stage: "queued", StartedAt: admitted}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	rt.SetScanJobs(jobs)
	list := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements", nil)
		rec := httptest.NewRecorder()
		rt.listEngagements(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list: code=%d body=%s", rec.Code, rec.Body.String())
		}
		var rows []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("rows = %d, want 1", len(rows))
		}
		return rows[0]
	}

	tests := []struct {
		name  string
		stage string
	}{
		{name: "admitted and not claimed", stage: "queued"},
		{name: "claimed and executing", stage: "acquiring target"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job.Stage = tc.stage
			if err := jobs.Save(context.Background(), job); err != nil {
				t.Fatal(err)
			}
			row := list()
			if row["last_scan_status"] != "running" {
				t.Fatalf("last_scan_status = %v, want running", row["last_scan_status"])
			}
			if row["last_scan_stage"] != tc.stage {
				t.Fatalf("last_scan_stage = %v, want %q", row["last_scan_stage"], tc.stage)
			}
			if got, _ := row["last_scan_date"].(string); !strings.HasPrefix(got, "2026-09-05T09:00:00") {
				t.Fatalf("last_scan_date = %v, want the admission time", row["last_scan_date"])
			}
		})
	}
}

func TestProcessScopeHTTPRoundTripAndInvalidEdit(t *testing.T) {
	rt, repo, audit := newEngRouter(t)
	const entity = "pe_11111111111111111111111111111111"
	body := `{"in_scope":[{"kind":"process","value":"` + entity + `"}],"out_of_scope":[]}`
	rec := engCall(rt.updateScope, http.MethodPut, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	got, err := repo.GetByID(context.Background(), "eng-1")
	want := engdom.Target{Kind: engdom.TargetProcess, Value: entity}
	if err != nil || len(got.Scope.InScope) != 1 || got.Scope.InScope[0] != want || !auditHas(audit, "engagement.scope.update") {
		t.Fatalf("scope not persisted/audited: %+v err=%v", got, err)
	}
	for _, bad := range []string{"1234", "pe_*", strings.ToUpper(entity), entity + " "} {
		raw, _ := json.Marshal(map[string]any{"in_scope": []map[string]string{{"kind": "process", "value": bad}}})
		rec = engCall(rt.updateScope, http.MethodPut, string(raw))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("accepted %q: %d", bad, rec.Code)
		}
		got, _ = repo.GetByID(context.Background(), "eng-1")
		if len(got.Scope.InScope) != 1 || got.Scope.InScope[0] != want {
			t.Fatal("invalid edit changed durable scope")
		}
	}
}

// TestEngagementScansCarryQueueState: a retried job keeps the stage of the earlier attempt, so the
// list must carry the queue state of the running scan beside it.
func TestEngagementScansCarryQueueState(t *testing.T) {
	rt, _, _ := newEngRouter(t)
	jobs := memory.NewScanJobStore()
	job := ports.ScanJob{ID: "job-r", EngagementID: "eng-1", Kind: "sbom", Status: ports.ScanRunning, Stage: "deriving findings", Progress: 92, StartedAt: time.Date(2026, 9, 5, 9, 0, 0, 0, time.UTC)}
	if err := jobs.CreateRunning(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	rt.SetScanJobs(jobs)
	list := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		rt.listEngagements(rec, httptest.NewRequest(http.MethodGet, "/api/v1/engagements", nil))
		return rec
	}
	row := func() map[string]any {
		rec := list()
		var rows []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); rec.Code != http.StatusOK || err != nil || len(rows) != 1 {
			t.Fatalf("list: code=%d err=%v body=%s", rec.Code, err, rec.Body.String())
		}
		return rows[0]
	}
	absent := func(name string) {
		t.Helper()
		if got, ok := row()["last_scan_queue_state"]; ok {
			t.Fatalf("%s: last_scan_queue_state = %v, want absent", name, got)
		}
	}

	absent("reader not wired")
	reader := &queuedScansFake{scan: &ports.HostScan{ID: "job-r", QueueState: "retry"}}
	rt.SetQueuedScans(reader)
	if got := row(); got["last_scan_queue_state"] != "retry" || got["last_scan_stage"] != "deriving findings" {
		t.Fatalf("retrying scan row = %v", got)
	}
	if reader.tenant != shared.DefaultTenant || len(reader.ids) != 1 || reader.ids[0] != "eng-1" {
		t.Fatalf("reader got tenant %q ids %v", reader.tenant, reader.ids)
	}
	reader.scan = &ports.HostScan{ID: "job-newer", QueueState: "retry"}
	absent("another job")
	reader.err = errors.New("queue down")
	if rec := list(); rec.Code != http.StatusInternalServerError {
		t.Fatalf("reader error: code=%d, want 500", rec.Code)
	}
	job.Status = ports.ScanSucceeded
	if err := jobs.Save(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	reader.calls = 0
	absent("finished job")
	if reader.calls != 0 {
		t.Fatalf("reader called %d times for a finished job", reader.calls)
	}
}
