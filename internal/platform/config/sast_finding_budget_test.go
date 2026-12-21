package config

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestSASTFindingBudgetSettings(t *testing.T) {
	cases := []struct {
		name    string
		total   string
		perFile string
		want    ports.SASTFindingBudget
		wantErr string
	}{
		{"unset keeps the defaults", "", "", ports.DefaultSASTFindingBudget(), ""},
		{"zero keeps the defaults", "0", "0", ports.DefaultSASTFindingBudget(), ""},
		{"both set", "1000", "100", ports.SASTFindingBudget{Total: 1000, PerFile: 100}, ""},
		{"at the bound", "2000", "2000", ports.SASTFindingBudget{Total: 2000, PerFile: 2000}, ""},
		{"past the bound", "2001", "", ports.SASTFindingBudget{Total: 2001, PerFile: 50}, "between 1 and 2000"},
		{"per file past the total", "40", "", ports.SASTFindingBudget{Total: 40, PerFile: 50}, "per-file finding budget"},
		{"negative per file", "", "-5", ports.SASTFindingBudget{Total: 500, PerFile: -5}, "per-file finding budget"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", tc.total)
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", tc.perFile)
			cfg := Load()
			if got := cfg.SASTFindingBudget(); got != tc.want {
				t.Errorf("SASTFindingBudget() = %+v, want %+v", got, tc.want)
			}
			err := cfg.ValidateSASTFindingBudget()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateSASTFindingBudget: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "SYNAPSE_SAST_MAX_FINDINGS") {
				t.Fatalf("ValidateSASTFindingBudget err = %v, want one naming the setting and %q", err, tc.wantErr)
			}
		})
	}
}
