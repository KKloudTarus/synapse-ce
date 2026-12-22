package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	recontools "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
)

// cannedSubfinderRunner stands in for the subfinder binary: it records the argv it was given and
// answers with fixed stdout, so no external host is contacted.
type cannedSubfinderRunner struct {
	stdout string
	mu     sync.Mutex
	args   []string
}

func (r *cannedSubfinderRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	r.mu.Lock()
	r.args = append([]string(nil), spec.Args...)
	r.mu.Unlock()
	return ports.ToolResult{Stdout: []byte(r.stdout)}, nil
}

// subfinderStats renders the source table subfinder -stats prints, in its own row format.
func subfinderStats(rows ...[3]any) string {
	var b strings.Builder
	b.WriteString("\n Source               Duration      Results     Errors\n" + strings.Repeat("─", 56) + "\n")
	lines := make([]string, 0, len(rows))
	for _, r := range rows {
		lines = append(lines, fmt.Sprintf(" %-20s %-10s %10d %10d", r[0], "1.204s", r[1], r[2]))
	}
	b.WriteString(strings.Join(lines, "\n") + "\n\n")
	return b.String()
}

func TestSubfinderRunWithoutAnsweringSourceIsNotAnEmptyResult(t *testing.T) {
	unreachable := subfinderStats(
		[3]any{"alienvault", 0, 1}, [3]any{"crtsh", 0, 1}, [3]any{"hackertarget", 0, 1},
	)
	cases := []struct {
		name          string
		stdout        string
		wantStatus    recon.Status
		wantStage     string
		wantErrorHas  []string
		wantObserved  *int
		wantInScope   int
		wantAvailable bool
		wantReason    string
		wantResults   int
	}{
		{
			name:          "every source failed",
			stdout:        unreachable,
			wantStatus:    recon.StatusFailed,
			wantStage:     reconuc.StageNoSourceAnswered,
			wantErrorHas:  []string{"search not observed", "none of the 3 passive source(s)", "alienvault, crtsh, hackertarget"},
			wantReason:    reconuc.ResultsReasonNotObserved,
			wantAvailable: false,
		},
		{
			name:          "no source statistics at all",
			stdout:        "",
			wantStatus:    recon.StatusFailed,
			wantStage:     reconuc.StageNoSourceAnswered,
			wantErrorHas:  []string{"search not observed", "no source statistics"},
			wantReason:    reconuc.ResultsReasonNotObserved,
			wantAvailable: false,
		},
		{
			name:          "sources answered with no names",
			stdout:        subfinderStats([3]any{"crtsh", 0, 0}, [3]any{"hackertarget", 0, 1}),
			wantStatus:    recon.StatusSucceeded,
			wantStage:     "done",
			wantObserved:  intPtr(0),
			wantAvailable: true,
		},
		{
			name:          "names found while other sources failed",
			stdout:        `{"host":"www.example.com","input":"example.com","source":"crtsh"}` + "\n" + unreachable,
			wantStatus:    recon.StatusSucceeded,
			wantStage:     "done",
			wantObserved:  intPtr(1),
			wantInScope:   1,
			wantAvailable: true,
			wantResults:   1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &cannedSubfinderRunner{stdout: tc.stdout}
			rt := newReconRouterWith(t, true, runner, map[string]ports.ReconTool{"subfinder": recontools.Subfinder{}})

			startRec := httptest.NewRecorder()
			rt.startReconRun(startRec, startReq(`{"tool":"subfinder","target":"example.com"}`))
			if startRec.Code != http.StatusAccepted {
				t.Fatalf("start = %d: %s", startRec.Code, startRec.Body.String())
			}
			var started recon.Run
			if err := json.Unmarshal(startRec.Body.Bytes(), &started); err != nil {
				t.Fatalf("decode start: %v", err)
			}
			if !slices.Contains(runner.args, "-stats") {
				t.Fatalf("subfinder argv = %v, want -stats so the source table is printed", runner.args)
			}

			getReq := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/e1/recon/runs/"+started.ID.String(), nil)
			getReq.SetPathValue("id", "e1")
			getReq.SetPathValue("rid", started.ID.String())
			getRec := httptest.NewRecorder()
			rt.getReconRun(getRec, getReq)
			var got recon.Run
			if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode run: %v", err)
			}
			if got.Status != tc.wantStatus || got.Stage != tc.wantStage {
				t.Fatalf("run = %s at %q (error %q), want %s at %q", got.Status, got.Stage, got.Error, tc.wantStatus, tc.wantStage)
			}
			for _, part := range tc.wantErrorHas {
				if !strings.Contains(got.Error, part) {
					t.Errorf("run error = %q, want it to contain %q", got.Error, part)
				}
			}
			if tc.wantObserved == nil {
				if got.ObservedCount != nil {
					t.Errorf("observedCount = %d, want none for an unobserved search", *got.ObservedCount)
				}
			} else if got.ObservedCount == nil || *got.ObservedCount != *tc.wantObserved {
				t.Errorf("observedCount = %v, want %d", got.ObservedCount, *tc.wantObserved)
			}
			if got.ResultCount != tc.wantInScope {
				t.Errorf("resultCount = %d, want %d", got.ResultCount, tc.wantInScope)
			}
			if got.EvidenceID == "" {
				t.Error("the tool output must still be sealed, so the reason can be checked against it")
			}

			resRec := httptest.NewRecorder()
			rt.getReconRunResults(resRec, resultsReq("e1", started.ID.String()))
			if resRec.Code != http.StatusOK {
				t.Fatalf("results = %d: %s", resRec.Code, resRec.Body.String())
			}
			var res reconuc.RunResults
			if err := json.Unmarshal(resRec.Body.Bytes(), &res); err != nil {
				t.Fatalf("decode results: %v", err)
			}
			if res.Available != tc.wantAvailable || res.Reason != tc.wantReason || len(res.Results) != tc.wantResults {
				t.Fatalf("results = %+v, want available=%v reason=%q with %d result(s)", res, tc.wantAvailable, tc.wantReason, tc.wantResults)
			}
		})
	}
}

func intPtr(n int) *int { return &n }
