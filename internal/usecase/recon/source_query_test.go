package recon

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sourceTool is a fakeTool that asks third-party sources, answering SourcesAnswered with a fixed verdict.
type sourceTool struct {
	fakeTool
	answered bool
	reason   string
	asked    *int
	stderr   *[]byte
}

func (s sourceTool) SourcesAnswered(stderr []byte) (bool, string) {
	*s.asked++
	if s.stderr != nil {
		*s.stderr = stderr
	}
	return s.answered, s.reason
}

var _ ports.SourceQueryTool = sourceTool{}

func TestSourceQueryToolEmptyOutputNeedsAnAnsweringSource(t *testing.T) {
	cases := []struct {
		name         string
		results      []recon.Result
		answered     bool
		wantStatus   recon.Status
		wantStage    string
		wantError    string
		wantObserved int // -1: none recorded
		wantAsked    int
		wantReason   string
		wantAvail    bool
	}{
		{
			name: "no source answered", answered: false,
			wantStatus: recon.StatusFailed, wantStage: StageNoSourceAnswered,
			wantError: "search not observed: all sources refused", wantObserved: -1, wantAsked: 1,
			wantReason: ResultsReasonNotObserved,
		},
		{
			name: "a source answered with no names", answered: true,
			wantStatus: recon.StatusSucceeded, wantStage: "done", wantObserved: 0, wantAsked: 1, wantAvail: true,
		},
		{
			name:     "names found, sources are not consulted",
			results:  []recon.Result{{Kind: recon.ResultSubdomain, Value: "www.example.com"}},
			answered: false, wantStatus: recon.StatusSucceeded, wantStage: "done", wantObserved: 1, wantAsked: 0, wantAvail: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := fakeTool{name: "subfinder", accepts: "domain", results: tc.results}
			h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte("tool output")}}, base, false)
			h.seedEngagement(t, true)
			asked := 0
			h.svc.tools["subfinder"] = sourceTool{fakeTool: base, answered: tc.answered, reason: "all sources refused", asked: &asked}

			ctx := context.Background()
			started, err := h.svc.Start(ctx, "alice", "e1", "subfinder", "example.com")
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			run, err := h.svc.Get(ctx, started.ID)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if run.Status != tc.wantStatus || run.Stage != tc.wantStage || run.Error != tc.wantError {
				t.Fatalf("run = %s at %q with error %q, want %s at %q with %q", run.Status, run.Stage, run.Error, tc.wantStatus, tc.wantStage, tc.wantError)
			}
			if asked != tc.wantAsked {
				t.Errorf("SourcesAnswered called %d time(s), want %d", asked, tc.wantAsked)
			}
			switch {
			case tc.wantObserved < 0 && run.ObservedCount != nil:
				t.Errorf("observedCount = %d, want none", *run.ObservedCount)
			case tc.wantObserved >= 0 && (run.ObservedCount == nil || *run.ObservedCount != tc.wantObserved):
				t.Errorf("observedCount = %v, want %d", run.ObservedCount, tc.wantObserved)
			}
			if !run.ValidOutcomeCounts() {
				t.Errorf("run counts are inconsistent: %+v", run)
			}

			res, err := h.svc.Results(ctx, "e1", run.ID)
			if err != nil {
				t.Fatalf("results: %v", err)
			}
			if res.Available != tc.wantAvail || res.Reason != tc.wantReason {
				t.Fatalf("results = %+v, want available=%v reason=%q", res, tc.wantAvail, tc.wantReason)
			}
		})
	}
}

// TestSourceErrorsAreSealedWithoutRequestURLs uses recorded subfinder output whose source errors quote
// request URLs with an API key.
func TestSourceErrorsAreSealedWithoutRequestURLs(t *testing.T) {
	stderr, err := os.ReadFile("../../infrastructure/recon/testdata/subfinder/keyed-verbose.stderr")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(stderr, []byte("KEY=FAKEKEY0000bw")) {
		t.Fatal("the recording must hold an API key in a URL")
	}
	base := fakeTool{name: "subfinder", accepts: "domain"}
	h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte("tool output\n"), Stderr: stderr}}, base, false)
	h.seedEngagement(t, true)
	asked, seen := 0, []byte(nil)
	h.svc.tools["subfinder"] = sourceTool{fakeTool: base, reason: "all sources refused", asked: &asked, stderr: &seen}

	ctx := context.Background()
	started, err := h.svc.Start(ctx, "alice", "e1", "subfinder", "example.com")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if !bytes.Equal(seen, stderr) {
		t.Errorf("SourcesAnswered read %d byte(s), want the %d byte(s) of stderr", len(seen), len(stderr))
	}
	run, err := h.svc.Get(ctx, started.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	ev, err := h.ev.Get(ctx, "e1", run.EvidenceID)
	if err != nil {
		t.Fatalf("sealed output: %v", err)
	}
	for _, leak := range []string{"FAKEKEY", "https://"} {
		if bytes.Contains(ev.Content, []byte(leak)) {
			t.Errorf("the sealed output holds %q", leak)
		}
	}
	for _, kept := range []string{"tool output\n", "Could not run source builtwith: unexpected status code 403", " builtwith            131ms               0          1\n"} {
		if !bytes.Contains(ev.Content, []byte(kept)) {
			t.Errorf("the sealed output lost %q", kept)
		}
	}
}
