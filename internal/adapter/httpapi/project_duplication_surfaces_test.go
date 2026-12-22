package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// TestProjectDuplicationReadsTheSameOnEverySurface imports a CI result through the real router and reads
// overall duplication from every place the console shows it: the gate snapshot the analysis history
// records, the Measures project node, the Overview tile and the analysis detail response. An import
// without a duplication report must read as unavailable everywhere; a report with no eligible code lines
// must read as a measured 0 everywhere; a nonzero density keeps its value.
func TestProjectDuplicationReadsTheSameOnEverySurface(t *testing.T) {
	tests := []struct {
		name      string
		report    *measure.DuplicationReport
		available bool
		value     float64
	}{
		{name: "no duplication report", report: nil, available: false},
		{name: "report with no eligible lines", report: &measure.DuplicationReport{}, available: true, value: 0},
		{name: "measured density", report: &measure.DuplicationReport{TotalLines: 100, DuplicatedLines: 20, Files: 1,
			Blocks: []measure.DuplicationBlock{{Tokens: 50, Occurrences: []measure.CodeRange{{File: "src/main.go", StartLine: 1, EndLine: 10}, {File: "src/main.go", StartLine: 51, EndLine: 60}}}}},
			available: true, value: 20},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := newImportRouter(t)
			svc, ok := rt.projects.(*projectuc.Service)
			if !ok {
				t.Fatalf("import router projects = %T, want *projectuc.Service", rt.projects)
			}
			if err := svc.SetCursorSecret([]byte("duplication-surfaces-test-secret-32b")); err != nil {
				t.Fatal(err)
			}
			handler := rt.Handler()
			result := &scauc.ScanResult{
				Target:       "/work/app",
				SourceCommit: "abcdef0123456789abcdef0123456789abcdef01",
				CodeQuality: &codequality.Report{
					Inventory:   measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 100}}},
					Duplication: tc.report,
				},
			}
			body, err := json.Marshal(map[string]any{
				"ci":     map[string]any{"provider": "github-actions", "run_url": "https://github.com/acme/app/actions/runs/7", "run_id": "7", "branch": "main"},
				"result": result,
			})
			if err != nil {
				t.Fatal(err)
			}
			if rec := serveNewCode(handler, http.MethodPost, "/api/v1/projects/app/analyses/import", string(body)); rec.Code != http.StatusCreated {
				t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
			}

			// Gate snapshot and analysis detail, from the history the console reads.
			history := serveNewCode(handler, http.MethodGet, "/api/v1/projects/app/analyses", "")
			var list struct {
				Items []struct {
					Measures             map[string]float64 `json:"measures"`
					DuplicationAvailable *bool              `json:"duplication_available"`
				} `json:"items"`
			}
			if err := json.Unmarshal(history.Body.Bytes(), &list); err != nil || len(list.Items) != 1 {
				t.Fatalf("history: %d %s err=%v", history.Code, history.Body.String(), err)
			}
			gateValue, gateMeasured := list.Items[0].Measures["duplication_density"]
			if gateMeasured != tc.available || (tc.available && gateValue != tc.value) {
				t.Fatalf("gate duplication_density = %v (present %v), want available=%v value=%v", gateValue, gateMeasured, tc.available, tc.value)
			}
			if list.Items[0].DuplicationAvailable == nil || *list.Items[0].DuplicationAvailable != tc.available {
				t.Fatalf("analysis duplication_available = %v, want %v", list.Items[0].DuplicationAvailable, tc.available)
			}

			// Measures project node.
			measuresRec := serveNewCode(handler, http.MethodGet, "/api/v1/projects/app/measures", "")
			var measures struct {
				Node struct {
					Duplication struct {
						DuplicationDensity overviewPercentage `json:"duplication_density"`
					} `json:"duplication"`
				} `json:"node"`
			}
			if err := json.Unmarshal(measuresRec.Body.Bytes(), &measures); err != nil || measuresRec.Code != http.StatusOK {
				t.Fatalf("measures: %d %s err=%v", measuresRec.Code, measuresRec.Body.String(), err)
			}
			checkDuplicationTile(t, "measures", measures.Node.Duplication.DuplicationDensity, tc.available, tc.value)

			// Overview overall tile.
			overview := serveNewCode(handler, http.MethodGet, "/api/v1/projects/app/overview", "")
			var got struct {
				Lenses struct {
					Overall struct {
						Duplications overviewPercentage `json:"duplications"`
					} `json:"overall"`
				} `json:"lenses"`
			}
			if err := json.Unmarshal(overview.Body.Bytes(), &got); err != nil || overview.Code != http.StatusOK {
				t.Fatalf("overview: %d %s err=%v", overview.Code, overview.Body.String(), err)
			}
			checkDuplicationTile(t, "overview", got.Lenses.Overall.Duplications, tc.available, tc.value)
		})
	}
}

func checkDuplicationTile(t *testing.T, surface string, got overviewPercentage, available bool, value float64) {
	t.Helper()
	if available {
		if got.Availability != "available" || got.Value == nil || *got.Value != value || got.UnavailableReason != nil {
			t.Fatalf("%s duplication = %+v, want available %v", surface, got, value)
		}
		return
	}
	if got.Availability != "unavailable" || got.Value != nil || got.UnavailableReason == nil || *got.UnavailableReason != "duplication_not_available" {
		t.Fatalf("%s duplication = %+v, want unavailable with duplication_not_available", surface, got)
	}
}
