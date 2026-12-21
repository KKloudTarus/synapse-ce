package codequality

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestNewRawFindingKeepsOnlyValidRanges(t *testing.T) {
	n := func(v int) *int { return &v }
	base := ports.CodeAnalysisRawFinding{Kind: "reliability", RuleID: "python-duplicate-dict-key", Severity: shared.SeverityMedium, Title: "Duplicate dictionary key", File: "keys.py", Line: 4}
	lineOnly := newRawFinding(base)
	for _, tc := range []struct {
		name       string
		endLine    int
		start, end *int
		ranged     bool
	}{
		{"valid", 4, n(4), n(7), true},
		{"no columns", 0, nil, nil, false},
		{"inverted", 4, n(7), n(4), false},
		{"end line before line", 3, n(1), n(2), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := base
			raw.EndLine, raw.StartColumn, raw.EndColumn = tc.endLine, tc.start, tc.end
			f := newRawFinding(raw)
			if f.ID != lineOnly.ID || f.DedupKey != lineOnly.DedupKey || f.Title != lineOnly.Title {
				t.Fatalf("identity changed: %s %s, want %s %s", f.ID, f.DedupKey, lineOnly.ID, lineOnly.DedupKey)
			}
			loc := f.SourceLocation
			if tc.ranged {
				if loc.StartColumn == nil || *loc.StartColumn != 4 || *loc.EndColumn != 7 || loc.EndLine != 4 {
					t.Fatalf("location = %+v, want columns 4..7 on line 4", loc)
				}
				return
			}
			if loc.StartColumn != nil || loc.EndColumn != nil || loc.StartLine != 4 || loc.EndLine != 4 {
				t.Fatalf("location = %+v, want line 4 only", loc)
			}
		})
	}
}
