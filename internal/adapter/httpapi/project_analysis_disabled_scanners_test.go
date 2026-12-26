package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

func TestImportedScanWithSecretOrMisconfigOffReportsIncompleteAndNamesScanner(t *testing.T) {
	const completedCQ = `"code_quality":{"duplication":{"total_lines":10},"ast_coverage":[{"dimension":"structural","status":"completed"},{"dimension":"bugs","status":"completed"}]}`

	cases := []struct {
		name           string
		outcomes       string
		wantIncomplete bool
		wantChecks     []string
	}{
		{
			name:     "all scanners on",
			outcomes: `[{"engine":"sast","required":true,"execution":"completed","coverage":"complete"},{"engine":"secrets","required":true,"execution":"completed","coverage":"complete"},{"engine":"iac","required":true,"execution":"completed","coverage":"complete"}]`,
		},
		{
			name:           "secret scan off",
			outcomes:       `[{"engine":"sast","required":true,"execution":"completed","coverage":"complete"},{"engine":"secrets","required":false,"execution":"not_run","coverage":"not_applicable","reason":"not_selected"},{"engine":"iac","required":true,"execution":"completed","coverage":"complete"}]`,
			wantIncomplete: true,
			wantChecks:     []string{"secret_scan"},
		},
		{
			name:           "misconfig scan off",
			outcomes:       `[{"engine":"sast","required":true,"execution":"completed","coverage":"complete"},{"engine":"secrets","required":true,"execution":"completed","coverage":"complete"},{"engine":"iac","required":false,"execution":"not_run","coverage":"not_applicable","reason":"not_selected"}]`,
			wantIncomplete: true,
			wantChecks:     []string{"misconfig_scan"},
		},
		{
			name:           "both secret and misconfig off",
			outcomes:       `[{"engine":"sast","required":true,"execution":"completed","coverage":"complete"},{"engine":"secrets","required":false,"execution":"not_run","coverage":"not_applicable","reason":"not_selected"},{"engine":"iac","required":false,"execution":"not_run","coverage":"not_applicable","reason":"not_selected"}]`,
			wantIncomplete: true,
			wantChecks:     []string{"secret_scan", "misconfig_scan"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := newImportRouter(t).Handler()
			do := func(method, path, body string, want int) []byte {
				t.Helper()
				req := httptest.NewRequest(method, "/api/v1/projects/app"+path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer ci")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
				}
				return rec.Body.Bytes()
			}
			body := `{"result":{` + completedCQ + `,"engine_outcomes":` + tc.outcomes + `}}`
			importRaw := do(http.MethodPost, "/analyses/import", body, http.StatusCreated)
			overviewRaw := do(http.MethodGet, "/overview", "", http.StatusOK)

			var imported struct {
				Gate struct {
					Passed     bool `json:"passed"`
					Incomplete bool `json:"incomplete"`
				} `json:"gate"`
				Rating struct {
					Gaps []rating.Gap `json:"gaps"`
				} `json:"rating"`
			}
			if err := json.Unmarshal(importRaw, &imported); err != nil {
				t.Fatalf("decode import: %v\n%s", err, importRaw)
			}
			var overview struct {
				Gate struct {
					Status string `json:"status"`
				} `json:"gate"`
				LatestAnalysis struct {
					Gaps []rating.Gap `json:"gaps"`
				} `json:"latest_analysis"`
				Lenses struct {
					Overall struct {
						Security struct {
							Availability string `json:"availability"`
						} `json:"security"`
					} `json:"overall"`
					NewCode struct {
						Security struct {
							Availability string `json:"availability"`
						} `json:"security"`
					} `json:"new_code"`
				} `json:"lenses"`
			}
			if err := json.Unmarshal(overviewRaw, &overview); err != nil {
				t.Fatalf("decode overview: %v\n%s", err, overviewRaw)
			}

			if imported.Gate.Incomplete != tc.wantIncomplete || imported.Gate.Passed == tc.wantIncomplete {
				t.Fatalf("import gate=%+v, want incomplete=%v", imported.Gate, tc.wantIncomplete)
			}
			wantOverviewStatus := "passed"
			wantSecurityAvail := "available"
			if tc.wantIncomplete {
				wantOverviewStatus = "incomplete"
				wantSecurityAvail = "unavailable"
			}
			if overview.Gate.Status != wantOverviewStatus {
				t.Fatalf("overview gate status=%q, want %q", overview.Gate.Status, wantOverviewStatus)
			}
			if overview.Lenses.Overall.Security.Availability != wantSecurityAvail {
				t.Fatalf("overview overall security availability=%q, want %q", overview.Lenses.Overall.Security.Availability, wantSecurityAvail)
			}
			if overview.Lenses.NewCode.Security.Availability != wantSecurityAvail {
				t.Fatalf("overview new_code security availability=%q, want %q", overview.Lenses.NewCode.Security.Availability, wantSecurityAvail)
			}

			checkNames := func(gaps []rating.Gap) []string {
				var names []string
				for _, g := range gaps {
					for _, m := range g.Missing {
						if m.Status == rating.CheckUnavailable && m.Reason == "not_selected" {
							names = append(names, m.Check)
						}
					}
				}
				return names
			}
			gotImportChecks := checkNames(imported.Rating.Gaps)
			gotOverviewChecks := checkNames(overview.LatestAnalysis.Gaps)
			if strings.Join(gotImportChecks, ",") != strings.Join(tc.wantChecks, ",") {
				t.Errorf("import missing checks=%v, want %v (gaps=%+v)", gotImportChecks, tc.wantChecks, imported.Rating.Gaps)
			}
			if strings.Join(gotOverviewChecks, ",") != strings.Join(tc.wantChecks, ",") {
				t.Errorf("overview missing checks=%v, want %v (gaps=%+v)", gotOverviewChecks, tc.wantChecks, overview.LatestAnalysis.Gaps)
			}
		})
	}
}
