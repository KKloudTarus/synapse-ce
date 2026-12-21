package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

// restartAnalysisFields is the part of a Project analysis this test reconciles: the grade gaps a
// missing check leaves and whether the gate could be decided. Both are kept as raw JSON so the three
// reads are compared byte for byte, including the absence of either field.
type restartAnalysisFields struct {
	Gaps       json.RawMessage
	Incomplete json.RawMessage
}

func restartFieldsOf(t *testing.T, raw []byte) restartAnalysisFields {
	t.Helper()
	var dto struct {
		Gate   map[string]json.RawMessage `json:"gate"`
		Rating map[string]json.RawMessage `json:"rating"`
	}
	if err := json.Unmarshal(raw, &dto); err != nil {
		t.Fatalf("decode analysis %s: %v", raw, err)
	}
	return restartAnalysisFields{Gaps: dto.Rating["gaps"], Incomplete: dto.Gate["incomplete"]}
}

func restartProjectRouter(t *testing.T, pool *pgxpool.Pool) *Router {
	t.Helper()
	svc := projectuc.NewService(postgres.NewProjectRepository(pool), postgres.NewEngagementRepository(pool), ownershipHTTPClock{}, &ownershipHTTPIDs{}, &fakeAudit{}, true)
	svc.SetAnalysisStore(postgres.NewProjectAnalysisStore(pool))
	// The stored findings carry no rule key, so the result sanitizer never consults the catalog.
	return &Router{log: discardLog(), projects: svc, rules: dummyRulesStub{}}
}

// restartNormalized decodes JSON into plain values so two documents that differ only in key order or
// whitespace compare equal, and any difference in a value does not.
func restartNormalized(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

// restartResult is the stored scan result: findings and a code-quality report, without rule keys.
const restartResult = `{"findings":[{"title":"open redirect","severity":"high","file":"app.py","line":12}],"code_quality":{"findings":[{"title":"duplicate dictionary key","file":"app.py","line":3}],"files_analyzed":34}}`

func restartRequest(method, target, body string, tenant shared.ID) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	return req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: tenant.String()}))
}

// TestProjectAnalysisGapsSurviveRestartPostgres stores a Project analysis whose reliability grade
// rests on a failed bug check, drops every connection, and reads the analysis back through a new pool
// and a new service the way the API does after a restart. The latest read, the read by id and the
// stored payload must agree byte for byte on rating.gaps and gate.incomplete, and agree on the whole
// analysis (coverage, ratings, gate, issue counts). The latest read must also return the stored
// findings result unchanged. A control Project whose checks all ran must carry neither field on any of
// the three paths.
func TestProjectAnalysisGapsSurviveRestartPostgres(t *testing.T) {
	pool := ownershipHTTPPool(t)
	ctx := context.Background()
	const tenant = shared.ID("restart-tenant")
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,'restart')`, tenant.String()); err != nil {
		t.Fatal(err)
	}

	before := restartProjectRouter(t, pool)
	failedBugs := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed, Reason: "analysis_failed"}}}}
	cases := []struct {
		key          string
		gaps         []rating.Gap
		wantGaps     bool
		wantIncomple bool
	}{
		{key: "with-gaps", gaps: failedBugs, wantGaps: true, wantIncomple: true},
		{key: "all-checks-ran", wantGaps: false, wantIncomple: false},
	}
	type saved struct {
		analysisID   string
		projectID    string
		beforeFields restartAnalysisFields
		beforeDTO    []byte
	}
	stored := map[string]saved{}
	for i, tc := range cases {
		rec := httptest.NewRecorder()
		body := `{"name":"` + tc.key + `","key":"` + tc.key + `","source_binding":{"Kind":"local","Value":"/repo"}}`
		before.createProject(rec, restartRequest(http.MethodPost, "/api/v1/projects", body, tenant))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s: code=%d body=%s", tc.key, rec.Code, rec.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
			t.Fatalf("create %s: body=%s err=%v", tc.key, rec.Body.String(), err)
		}
		analysis, err := projectanalysis.Build(projectanalysis.Input{
			ID: "restart-analysis-" + tc.key, TenantID: tenant, ProjectID: shared.ID(created.ID), ProjectKey: tc.key,
			CreatedAt: time.Unix(1_800_000_000+int64(i), 0).UTC(), LinesOfCode: 100, RatingGaps: tc.gaps,
			Coverage: &measure.CoverageReport{CoveredLines: 60, TotalLines: 80},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(analysis.Rating.Gaps) > 0; got != tc.wantGaps {
			t.Fatalf("%s: built gaps = %v, want %v", tc.key, analysis.Rating.Gaps, tc.wantGaps)
		}
		if analysis.Gate.Incomplete != tc.wantIncomple {
			t.Fatalf("%s: built gate incomplete = %v, want %v", tc.key, analysis.Gate.Incomplete, tc.wantIncomple)
		}
		if err := postgres.NewProjectAnalysisStore(pool).SaveWithResult(ctx, analysis, []byte(restartResult)); err != nil {
			t.Fatal(err)
		}
		dto, err := json.Marshal(projectAnalysisDTO(analysis))
		if err != nil {
			t.Fatal(err)
		}
		stored[tc.key] = saved{analysisID: analysis.ID, projectID: analysis.ProjectID, beforeFields: restartFieldsOf(t, dto), beforeDTO: dto}
	}

	// Restart: every connection of the first pool is closed and nothing cached in the first service
	// survives. The second pool reconnects with the same runtime role.
	cfg := pool.Config()
	pool.Close()
	after, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(after.Close)
	if err := postgres.CheckRLSRuntimeRole(ctx, after); err != nil {
		t.Fatal(err)
	}
	rt := restartProjectRouter(t, after)

	for _, tc := range cases {
		s := stored[tc.key]

		req := restartRequest(http.MethodGet, "/api/v1/projects/"+tc.key+"/analysis", "", tenant)
		req.SetPathValue("key", tc.key)
		rec := httptest.NewRecorder()
		rt.latestProjectAnalysis(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s latest: code=%d body=%s", tc.key, rec.Code, rec.Body.String())
		}
		var latest struct {
			Analysis json.RawMessage `json:"analysis"`
			Result   json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &latest); err != nil {
			t.Fatal(err)
		}
		latestFields := restartFieldsOf(t, latest.Analysis)

		req = restartRequest(http.MethodGet, "/api/v1/projects/"+tc.key+"/analyses/"+s.analysisID, "", tenant)
		req.SetPathValue("key", tc.key)
		req.SetPathValue("id", s.analysisID)
		rec = httptest.NewRecorder()
		rt.getProjectAnalysis(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s by id: code=%d body=%s", tc.key, rec.Code, rec.Body.String())
		}
		byIDFields := restartFieldsOf(t, rec.Body.Bytes())

		var payload, storedResult []byte
		if err := postgres.WithTenant(ctx, after, tenant.String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT payload, result FROM project_analyses WHERE tenant_id=$1 AND id=$2`, tenant.String(), s.analysisID).Scan(&payload, &storedResult)
		}); err != nil {
			t.Fatal(err)
		}
		var storedAnalysis projectanalysis.Analysis
		if err := json.Unmarshal(payload, &storedAnalysis); err != nil {
			t.Fatal(err)
		}
		if storedAnalysis.ProjectID != s.projectID {
			t.Fatalf("%s: stored project = %q, want %q", tc.key, storedAnalysis.ProjectID, s.projectID)
		}
		storedDTO, err := json.Marshal(projectAnalysisDTO(storedAnalysis))
		if err != nil {
			t.Fatal(err)
		}
		storedFields := restartFieldsOf(t, storedDTO)

		want := restartNormalized(t, s.beforeDTO)
		for _, read := range []struct {
			name string
			raw  []byte
		}{{"latest", latest.Analysis}, {"by id", rec.Body.Bytes()}, {"stored", storedDTO}} {
			if got := restartNormalized(t, read.raw); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: analysis differs after restart\n got %s\nwant %s", tc.key, read.name, read.raw, s.beforeDTO)
			}
		}
		if got, wantResult := restartNormalized(t, latest.Result), restartNormalized(t, storedResult); !reflect.DeepEqual(got, wantResult) {
			t.Errorf("%s latest: result = %s, stored %s", tc.key, latest.Result, storedResult)
		}
		if got, wantResult := restartNormalized(t, storedResult), restartNormalized(t, []byte(restartResult)); !reflect.DeepEqual(got, wantResult) {
			t.Errorf("%s stored result = %s, want %s", tc.key, storedResult, restartResult)
		}

		for _, read := range []struct {
			name   string
			fields restartAnalysisFields
		}{{"latest", latestFields}, {"by id", byIDFields}, {"stored", storedFields}} {
			if !bytes.Equal(read.fields.Gaps, s.beforeFields.Gaps) {
				t.Errorf("%s %s: rating.gaps = %s, want %s", tc.key, read.name, read.fields.Gaps, s.beforeFields.Gaps)
			}
			if !bytes.Equal(read.fields.Incomplete, s.beforeFields.Incomplete) {
				t.Errorf("%s %s: gate.incomplete = %s, want %s", tc.key, read.name, read.fields.Incomplete, s.beforeFields.Incomplete)
			}
		}
		if got := len(s.beforeFields.Gaps) > 0; got != tc.wantGaps {
			t.Errorf("%s: rating.gaps present = %v, want %v (%s)", tc.key, got, tc.wantGaps, s.beforeFields.Gaps)
		}
		if want := tc.wantIncomple; (string(s.beforeFields.Incomplete) == "true") != want {
			t.Errorf("%s: gate.incomplete = %s, want present=%v", tc.key, s.beforeFields.Incomplete, want)
		}
		if !tc.wantIncomple && s.beforeFields.Incomplete != nil {
			t.Errorf("%s: a decided gate must omit incomplete, got %s", tc.key, s.beforeFields.Incomplete)
		}
	}
}
