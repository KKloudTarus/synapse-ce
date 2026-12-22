package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// TestProjectOverviewNewCodeLensReportsImportedMeasures drives the whole path a pipeline takes: a CI
// import through the real router, the recorder that builds the gate snapshot, and the Overview read. The
// New Code tiles must show the same new_coverage and new_duplication the analysis history records, a
// measured zero must stay a value, and an import without changed lines must keep the changed-line reason.
func TestProjectOverviewNewCodeLensReportsImportedMeasures(t *testing.T) {
	type metric struct {
		available bool
		value     float64
	}
	tests := []struct {
		name         string
		uncovered    func(line int) bool
		blocks       [][2]int
		changed      bool
		coverage     metric
		duplications metric
	}{
		{
			// Lines 1-20 changed and covered; duplication blocks on 1-10 and 51-60, so 10 of the 20
			// changed lines are duplicated.
			name:      "measured",
			uncovered: func(line int) bool { return line > 90 },
			blocks:    [][2]int{{1, 10}, {51, 60}},
			changed:   true, coverage: metric{true, 100}, duplications: metric{true, 50},
		},
		{
			// The changed lines are all uncovered and no duplication touches them: both are a measured 0.
			name:      "measured zero",
			uncovered: func(line int) bool { return line <= 20 },
			blocks:    [][2]int{{51, 60}, {71, 80}},
			changed:   true, coverage: metric{true, 0}, duplications: metric{true, 0},
		},
		{
			// The same reports with no diff: nothing was measured on changed lines.
			name:      "no changed lines",
			uncovered: func(line int) bool { return line > 90 },
			blocks:    [][2]int{{1, 10}, {51, 60}},
			changed:   false, coverage: metric{false, 0}, duplications: metric{false, 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := newImportRouter(t).Handler()
			body, err := json.Marshal(map[string]any{
				"ci":     map[string]any{"provider": "github-actions", "run_url": "https://github.com/acme/app/actions/runs/9", "run_id": "9", "branch": "main"},
				"result": newCodeImportResult(tc.uncovered, tc.blocks, tc.changed),
			})
			if err != nil {
				t.Fatal(err)
			}
			rec := serveNewCode(handler, http.MethodPost, "/api/v1/projects/app/analyses/import", string(body))
			if rec.Code != http.StatusCreated {
				t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
			}

			history := serveNewCode(handler, http.MethodGet, "/api/v1/projects/app/analyses", "")
			if history.Code != http.StatusOK {
				t.Fatalf("history: %d %s", history.Code, history.Body.String())
			}
			var list struct {
				Items []struct {
					Measures map[string]float64 `json:"measures"`
				} `json:"items"`
			}
			if err := json.Unmarshal(history.Body.Bytes(), &list); err != nil || len(list.Items) != 1 {
				t.Fatalf("history = %s err=%v", history.Body.String(), err)
			}
			stored := list.Items[0].Measures

			overview := serveNewCode(handler, http.MethodGet, "/api/v1/projects/app/overview", "")
			if overview.Code != http.StatusOK {
				t.Fatalf("overview: %d %s", overview.Code, overview.Body.String())
			}
			var got struct {
				Lenses struct {
					NewCode struct {
						Coverage     overviewPercentage `json:"coverage"`
						Duplications overviewPercentage `json:"duplications"`
					} `json:"new_code"`
				} `json:"lenses"`
			}
			if err := json.Unmarshal(overview.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				label  string
				key    string
				tile   overviewPercentage
				expect metric
			}{
				{"coverage", "new_coverage", got.Lenses.NewCode.Coverage, tc.coverage},
				{"duplications", "new_duplication", got.Lenses.NewCode.Duplications, tc.duplications},
			} {
				recorded, present := stored[c.key]
				if present != c.expect.available || (present && recorded != c.expect.value) {
					t.Fatalf("history %s = %v (present %v), want %+v", c.key, recorded, present, c.expect)
				}
				if c.expect.available {
					if c.tile.Availability != "available" || c.tile.Value == nil || *c.tile.Value != recorded || c.tile.UnavailableReason != nil {
						t.Fatalf("new_code.%s = %+v, want available %v (the recorded %s)", c.label, c.tile, recorded, c.key)
					}
					continue
				}
				if c.tile.Availability != "unavailable" || c.tile.Value != nil || c.tile.UnavailableReason == nil || *c.tile.UnavailableReason != "changed_line_metrics_not_available" {
					t.Fatalf("new_code.%s = %+v, want unavailable with changed_line_metrics_not_available", c.label, c.tile)
				}
			}
		})
	}
}

type overviewPercentage struct {
	Availability      string   `json:"availability"`
	Value             *float64 `json:"value"`
	UnavailableReason *string  `json:"unavailable_reason"`
}

func serveNewCode(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer ci")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// newCodeImportResult is a 100-line Go file with line coverage and a duplication report. When changed is
// set the diff adds lines 1-20 of that file.
func newCodeImportResult(uncovered func(int) bool, blocks [][2]int, changed bool) *scauc.ScanResult {
	lines := map[int]bool{}
	covered := 0
	for line := 1; line <= 100; line++ {
		lines[line] = !uncovered(line)
		if lines[line] {
			covered++
		}
	}
	dup := &measure.DuplicationReport{TotalLines: 100, Files: 1}
	for _, b := range blocks {
		dup.Blocks = append(dup.Blocks, measure.DuplicationBlock{Tokens: 50, Occurrences: []measure.CodeRange{{File: "src/main.go", StartLine: b[0], EndLine: b[1]}}})
		dup.DuplicatedLines += b[1] - b[0] + 1
	}
	result := &scauc.ScanResult{
		Target:       "/work/app",
		SourceCommit: "abcdef0123456789abcdef0123456789abcdef01",
		CodeQuality: &codequality.Report{
			Inventory:   measure.Inventory{Files: []measure.FileInventory{{Path: "src/main.go", Language: "go", CodeLines: 100}}},
			Duplication: dup,
		},
		LineCoverage: &measure.CoverageReport{CoveredLines: covered, TotalLines: 100, Lines: measure.LineCoverage{"src/main.go": lines}},
	}
	if changed {
		result.FileChanges = []projectanalysis.FileChange{{Status: projectanalysis.FileStatusModified, OldPath: "src/main.go", NewPath: "src/main.go", Added: []projectanalysis.LineRange{{Start: 1, End: 20}}}}
	}
	return result
}
