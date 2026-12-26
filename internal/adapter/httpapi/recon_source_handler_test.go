package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	recontools "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
)

// recordedSubfinderRunner stands in for the subfinder binary: it records the argv it was given and
// answers with output recorded from the real binary, so no external host is contacted.
type recordedSubfinderRunner struct {
	stdout, stderr []byte
	mu             sync.Mutex
	args           []string
}

func (r *recordedSubfinderRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	r.mu.Lock()
	r.args = append([]string(nil), spec.Args...)
	r.mu.Unlock()
	return ports.ToolResult{Stdout: r.stdout, Stderr: r.stderr}, nil
}

// readSubfinderRecording returns one recorded stream, or nothing when the recording has none.
func readSubfinderRecording(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../infrastructure/recon/testdata/subfinder/" + name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return b
}

func TestSubfinderRunWithoutAnsweringSourceIsNotAnEmptyResult(t *testing.T) {
	cases := []struct {
		name          string
		recording     string // empty: the tool wrote nothing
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
			recording:     "offline",
			wantStatus:    recon.StatusFailed,
			wantStage:     reconuc.StageNoSourceAnswered,
			wantErrorHas:  []string{"search not observed", "none of the 7 passive source(s)", "alienvault, anubis, crtsh"},
			wantReason:    reconuc.ResultsReasonNotObserved,
			wantAvailable: false,
		},
		{
			name:          "no source statistics at all",
			wantStatus:    recon.StatusFailed,
			wantStage:     reconuc.StageNoSourceAnswered,
			wantErrorHas:  []string{"search not observed", "no source that is known to have been asked"},
			wantReason:    reconuc.ResultsReasonNotObserved,
			wantAvailable: false,
		},
		{
			name:          "sources answered with no names",
			recording:     "empty",
			wantStatus:    recon.StatusSucceeded,
			wantStage:     "done",
			wantObserved:  intPtr(0),
			wantAvailable: true,
		},
		{
			name:          "one source answered with no names, the others failed",
			recording:     "partial",
			wantStatus:    recon.StatusSucceeded,
			wantStage:     "done",
			wantObserved:  intPtr(0),
			wantAvailable: true,
		},
		{
			name:          "names found while other sources failed",
			recording:     "names-partial",
			wantStatus:    recon.StatusSucceeded,
			wantStage:     "done",
			wantObserved:  intPtr(2),
			wantInScope:   2,
			wantAvailable: true,
			wantResults:   2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordedSubfinderRunner{}
			if tc.recording != "" {
				runner.stdout = readSubfinderRecording(t, tc.recording+".stdout")
				runner.stderr = readSubfinderRecording(t, tc.recording+".stderr")
				if len(runner.stderr) == 0 {
					t.Fatalf("recording %q has no source statistics", tc.recording)
				}
			}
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
			if !slices.Contains(runner.args, "-stats") || slices.Contains(runner.args, "-silent") {
				t.Fatalf("subfinder argv = %v, want -stats without -silent so the source table is printed", runner.args)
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
