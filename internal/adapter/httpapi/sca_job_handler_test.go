package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// scanJobsFake is an in-test scan-job store: adapter tests stay free of infrastructure imports.
type scanJobsFake struct{ jobs map[string]ports.ScanJob }

func (s scanJobsFake) CreateRunning(context.Context, ports.ScanJob) error { return nil }
func (s scanJobsFake) Save(context.Context, ports.ScanJob) error          { return nil }

func (s scanJobsFake) LatestForEngagement(_ context.Context, engagementID shared.ID) (ports.ScanJob, error) {
	for _, job := range s.jobs {
		if job.EngagementID == engagementID.String() {
			return job, nil
		}
	}
	return ports.ScanJob{}, shared.ErrNotFound
}

func (s scanJobsFake) LatestForEngagements(context.Context, []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	return map[shared.ID]ports.ScanJob{}, nil
}

func (s scanJobsFake) LatestProjectAnalysisForEngagement(context.Context, shared.ID) (ports.ScanJob, error) {
	return ports.ScanJob{}, shared.ErrNotFound
}

func (s scanJobsFake) LatestProjectAnalysisForEngagements(context.Context, []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	return map[shared.ID]ports.ScanJob{}, nil
}

func (s scanJobsFake) GetJob(_ context.Context, id string) (ports.ScanJob, error) {
	job, ok := s.jobs[id]
	if !ok {
		return ports.ScanJob{}, shared.ErrNotFound
	}
	return job, nil
}

func (s scanJobsFake) ListStaleRunning(context.Context, time.Time, int) ([]ports.StaleScanJob, error) {
	return nil, nil
}

// newScanJobRouter wires the scan-job read route over two tenants' engagements and one scan job
// owned by tenantA.
func newScanJobRouter(t *testing.T) *Router {
	t.Helper()
	repo := newEngRepoFake()
	for _, e := range []*engdom.Engagement{
		{ID: "engA", TenantID: "tenantA", Name: "A", Client: "A", Status: engdom.StatusActive},
		{ID: "engB", TenantID: "tenantB", Name: "B", Client: "B", Status: engdom.StatusActive},
	} {
		if err := repo.Create(context.Background(), e); err != nil {
			t.Fatalf("seed engagement %s: %v", e.ID, err)
		}
	}
	jobs := scanJobsFake{jobs: map[string]ports.ScanJob{
		"job-A": {ID: "job-A", EngagementID: "engA", Target: "tenant-a-secret-target", Kind: "local", Status: ports.ScanRunning, Stage: "resolve"},
	}}
	rt := &Router{
		log: discardLog(),
		eng: enguc.NewService(repo, fixedClock{t: time.Unix(1, 0)}, engIDs{}, &fakeAudit{}),
		sca: scauc.NewService(nil, nil, nil, nil, jobs, nil, nil, nil, ports.Provenance{}, fixedClock{}, &fakeAudit{}, shared.SeverityInfo, 0, nil, nil, nil, nil, nil, nil, nil),
	}
	return rt
}

func scanJobCall(rt *Router, tenant, jobID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sca/scans/"+jobID, nil)
	req.SetPathValue("id", jobID)
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "p", Role: "consultant", TenantID: tenant}))
	rec := httptest.NewRecorder()
	rt.scanJob(rec, req)
	return rec
}

func TestScanJobReturnsOwnTenantJob(t *testing.T) {
	rec := scanJobCall(newScanJobRouter(t), "tenantA", "job-A")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var job ports.ScanJob
	if err := json.NewDecoder(rec.Body).Decode(&job); err != nil {
		t.Fatalf("decode scan job: %v", err)
	}
	if job.ID != "job-A" || job.Status != ports.ScanRunning {
		t.Fatalf("job = %+v", job)
	}
}

// The engagement is in the RESPONSE, not the path, so withEngTenant cannot wrap this route. The
// handler must re-check the tenant itself and leak nothing about another tenant's scan.
func TestScanJobCrossTenantIsNotFoundAndLeaksNothing(t *testing.T) {
	rec := scanJobCall(newScanJobRouter(t), "tenantB", "job-A")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404, body = %s", rec.Code, rec.Body.String())
	}
	for _, leak := range []string{"job-A", "engA", "tenant-a-secret-target"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("cross-tenant response leaked %q: %s", leak, rec.Body.String())
		}
	}
}

func TestScanJobUnknownIDIsNotFound(t *testing.T) {
	rec := scanJobCall(newScanJobRouter(t), "tenantA", "job-missing")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404, body = %s", rec.Code, rec.Body.String())
	}
}

func TestScanJobRequiresID(t *testing.T) {
	rt := newScanJobRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sca/scans/", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "p", Role: "consultant", TenantID: "tenantA"}))
	rec := httptest.NewRecorder()
	rt.scanJob(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body = %s", rec.Code, rec.Body.String())
	}
}

// queuedScansFake returns one settable queue row and records what it was asked for.
type queuedScansFake struct {
	scan   *ports.HostScan
	err    error
	calls  int
	tenant shared.ID
	ids    []shared.ID
}

func (f *queuedScansFake) LatestHostScans(_ context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*ports.HostScan, error) {
	f.calls, f.tenant, f.ids = f.calls+1, tenantID, ids
	if f.err != nil {
		return nil, f.err
	}
	out := map[shared.ID]*ports.HostScan{}
	for _, id := range ids {
		out[id] = f.scan
	}
	return out, nil
}

func TestScanReadsCarryQueueState(t *testing.T) {
	status := func(rt *Router) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/engA/scan", nil)
		req.SetPathValue("id", "engA")
		rec := httptest.NewRecorder()
		rt.scanStatus(rec, req)
		return rec
	}
	byID := func(rt *Router) *httptest.ResponseRecorder { return scanJobCall(rt, "tenantA", "job-A") }
	for name, call := range map[string]func(*Router) *httptest.ResponseRecorder{"by id": byID, "latest": status} {
		t.Run(name, func(t *testing.T) {
			rt := newScanJobRouter(t)
			if rec := call(rt); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "queue_state") {
				t.Fatalf("without a reader: %d %s", rec.Code, rec.Body.String())
			}
			rt.SetQueuedScans(&queuedScansFake{scan: &ports.HostScan{ID: "job-A", QueueState: "retry"}})
			rec := call(rt)
			for _, want := range []string{`"queue_state":"retry"`, `"stage":"resolve"`, `"status":"running"`} {
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
					t.Fatalf("missing %s: %d %s", want, rec.Code, rec.Body.String())
				}
			}
		})
	}
	rt, reader := newScanJobRouter(t), &queuedScansFake{}
	rt.SetQueuedScans(reader)
	if rec := scanJobCall(rt, "tenantB", "job-A"); rec.Code != http.StatusNotFound || reader.calls != 0 {
		t.Fatalf("cross tenant: status %d, reader calls %d", rec.Code, reader.calls)
	}
}
