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

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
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

// restartVersion is one analysis of a Project: its findings, given to the analysis so the issue counts
// and grades are not the empty defaults, and the stored scan result that reports the same findings
// without rule keys.
type restartVersion struct {
	name     string
	offset   time.Duration
	findings []finding.Finding
	coverage measure.CoverageReport
	result   string
	gaps     bool
}

// restartVersions are saved newest first, and the older one has the greater id, so neither insertion
// order nor id order can stand in for created_at when the latest analysis is chosen.
var restartVersions = []restartVersion{
	{
		name: "newer", offset: time.Minute, gaps: true, coverage: measure.CoverageReport{CoveredLines: 60, TotalLines: 80},
		findings: []finding.Finding{
			{ID: "open-redirect", DedupKey: "open-redirect", Kind: finding.KindSAST, Severity: shared.SeverityHigh, Status: finding.StatusOpen},
			{ID: "duplicate-key", DedupKey: "duplicate-key", Kind: finding.KindReliability, Severity: shared.SeverityMedium, Status: finding.StatusOpen},
		},
		result: `{"findings":[{"title":"open redirect","severity":"high","file":"app.py","line":12}],"code_quality":{"findings":[{"title":"duplicate dictionary key","severity":"medium","file":"app.py","line":3}],"files_analyzed":34}}`,
	},
	{
		name: "older", coverage: measure.CoverageReport{CoveredLines: 50, TotalLines: 80},
		findings: []finding.Finding{
			{ID: "long-function", DedupKey: "long-function", Kind: finding.KindQuality, Severity: shared.SeverityLow, Status: finding.StatusOpen},
		},
		result: `{"findings":[],"code_quality":{"findings":[{"title":"long function","severity":"low","file":"app.py","line":40}],"files_analyzed":33}}`,
	},
}

func restartRequest(method, target, body string, tenant shared.ID) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	return req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice", TenantID: tenant.String()}))
}

// TestProjectAnalysisGapsSurviveRestartPostgres stores two analyses per Project, the newer one's
// reliability grade resting on a failed bug check, drops every connection, and reads the analyses back
// through a new pool and a new service the way the API does after a restart. The latest read must
// return the newer analysis and its findings result; the read by id must return the analysis asked
// for; and both must agree with the stored payload on the whole analysis (coverage, ratings, gate,
// issue counts) and byte for byte on rating.gaps and gate.incomplete. A control Project whose checks
// all ran must carry neither field on any path.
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
	// The findings meet this condition and the bug check that did not run could still break it, so only the
	// missing check decides whether the gate is incomplete.
	gate := qualitygate.Gate{Name: "Reliability", Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricReliability, Op: qualitygate.OpLE, Threshold: 4}}}
	type saved struct {
		analysisID   string
		projectID    string
		result       string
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
		for _, v := range restartVersions {
			var gaps []rating.Gap
			if v.gaps {
				gaps = tc.gaps
			}
			coverage := v.coverage
			analysis, err := projectanalysis.Build(projectanalysis.Input{
				ID: "restart-analysis-" + tc.key + "-" + v.name, TenantID: tenant, ProjectID: shared.ID(created.ID), ProjectKey: tc.key,
				CreatedAt: time.Unix(1_800_000_000+int64(i)*3600, 0).UTC().Add(v.offset), LinesOfCode: 100, RatingGaps: gaps,
				Coverage: &coverage, Findings: v.findings, Gate: gate,
			})
			if err != nil {
				t.Fatal(err)
			}
			if analysis.Issues.Total != len(v.findings) {
				t.Fatalf("%s %s: built %d issues, want %d", tc.key, v.name, analysis.Issues.Total, len(v.findings))
			}
			if wantGaps := v.gaps && tc.wantGaps; (len(analysis.Rating.Gaps) > 0) != wantGaps {
				t.Fatalf("%s %s: built gaps = %v, want %v", tc.key, v.name, analysis.Rating.Gaps, wantGaps)
			}
			if wantIncomplete := v.gaps && tc.wantIncomple; analysis.Gate.Incomplete != wantIncomplete {
				t.Fatalf("%s %s: built gate incomplete = %v, want %v", tc.key, v.name, analysis.Gate.Incomplete, wantIncomplete)
			}
			if err := postgres.NewProjectAnalysisStore(pool).SaveWithResult(ctx, analysis, []byte(v.result)); err != nil {
				t.Fatal(err)
			}
			dto, err := json.Marshal(projectAnalysisDTO(analysis))
			if err != nil {
				t.Fatal(err)
			}
			stored[tc.key+"/"+v.name] = saved{analysisID: analysis.ID, projectID: analysis.ProjectID, result: v.result, beforeFields: restartFieldsOf(t, dto), beforeDTO: dto}
		}
	}
	// The newest analysis is what the latest read must return, so the two versions must differ there.
	if w, o := stored["with-gaps/newer"], stored["with-gaps/older"]; bytes.Equal(w.beforeFields.Gaps, o.beforeFields.Gaps) {
		t.Fatalf("newer and older analyses carry the same rating.gaps %s", w.beforeFields.Gaps)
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

	type read struct {
		name string
		raw  []byte
	}
	for _, tc := range cases {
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

		for _, v := range restartVersions {
			s := stored[tc.key+"/"+v.name]
			label := tc.key + " " + v.name

			req = restartRequest(http.MethodGet, "/api/v1/projects/"+tc.key+"/analyses/"+s.analysisID, "", tenant)
			req.SetPathValue("key", tc.key)
			req.SetPathValue("id", s.analysisID)
			rec = httptest.NewRecorder()
			rt.getProjectAnalysis(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s by id: code=%d body=%s", label, rec.Code, rec.Body.String())
			}
			reads := []read{{"by id", rec.Body.Bytes()}}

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
				t.Fatalf("%s: stored project = %q, want %q", label, storedAnalysis.ProjectID, s.projectID)
			}
			storedDTO, err := json.Marshal(projectAnalysisDTO(storedAnalysis))
			if err != nil {
				t.Fatal(err)
			}
			reads = append(reads, read{"stored", storedDTO})
			if got, wantResult := restartNormalized(t, storedResult), restartNormalized(t, []byte(s.result)); !reflect.DeepEqual(got, wantResult) {
				t.Errorf("%s stored result = %s, want %s", label, storedResult, s.result)
			}
			if v.name == "newer" {
				reads = append(reads, read{"latest", latest.Analysis})
				if got, wantResult := restartNormalized(t, latest.Result), restartNormalized(t, []byte(s.result)); !reflect.DeepEqual(got, wantResult) {
					t.Errorf("%s latest: result = %s, want %s", label, latest.Result, s.result)
				}
			}

			want := restartNormalized(t, s.beforeDTO)
			for _, r := range reads {
				if got := restartNormalized(t, r.raw); !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s: analysis differs after restart\n got %s\nwant %s", label, r.name, r.raw, s.beforeDTO)
				}
				fields := restartFieldsOf(t, r.raw)
				if !bytes.Equal(fields.Gaps, s.beforeFields.Gaps) {
					t.Errorf("%s %s: rating.gaps = %s, want %s", label, r.name, fields.Gaps, s.beforeFields.Gaps)
				}
				if !bytes.Equal(fields.Incomplete, s.beforeFields.Incomplete) {
					t.Errorf("%s %s: gate.incomplete = %s, want %s", label, r.name, fields.Incomplete, s.beforeFields.Incomplete)
				}
			}
			wantGaps, wantIncomplete := v.gaps && tc.wantGaps, v.gaps && tc.wantIncomple
			if got := len(s.beforeFields.Gaps) > 0; got != wantGaps {
				t.Errorf("%s: rating.gaps present = %v, want %v (%s)", label, got, wantGaps, s.beforeFields.Gaps)
			}
			if (string(s.beforeFields.Incomplete) == "true") != wantIncomplete {
				t.Errorf("%s: gate.incomplete = %s, want present=%v", label, s.beforeFields.Incomplete, wantIncomplete)
			}
			if !wantIncomplete && s.beforeFields.Incomplete != nil {
				t.Errorf("%s: a decided gate must omit incomplete, got %s", label, s.beforeFields.Incomplete)
			}
		}
	}
}
