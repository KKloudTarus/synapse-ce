package scacompose

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// An out-of-range SAST finding budget is refused when the execution adapters are built, which is startup
// for synapse-api and synapse-worker, before any scan can run with it.
func TestBuildExecutionRefusesAnInvalidSASTFindingBudget(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
	}{
		{"past the bound", config.Config{SASTMaxFindings: 2001}},
		{"per file past the total", config.Config{SASTMaxFindings: 10, SASTMaxFindingsPerFile: 11}},
		{"negative", config.Config{SASTMaxFindingsPerFile: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildExecution(context.Background(), tc.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
			if err == nil || !strings.Contains(err.Error(), "SYNAPSE_SAST_MAX_FINDINGS") {
				t.Fatalf("BuildExecution err = %v, want the finding budget refused", err)
			}
		})
	}
}
