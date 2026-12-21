package export

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

func TestSARIFColumnRegionConvertsOrDeclines(t *testing.T) {
	n := func(v int) *int { return &v }
	lines := map[int]string{1: "données = {'é': 1, \"é\": 2}", 2: "    'a': 3,"}
	reader := func(file string, line int) (string, bool) {
		text, ok := lines[line]
		return text, ok && file == "keys.py"
	}
	for _, tc := range []struct {
		name       string
		loc        *finding.SourceLocation
		read       func(string, int) (string, bool)
		ok         bool
		start, end int
		startLine  int
		reportedAt int
	}{
		{"non-ascii prefix", &finding.SourceLocation{File: "keys.py", StartLine: 1, EndLine: 1, StartColumn: n(21), EndColumn: n(25)}, reader, true, 20, 23, 1, 1},
		{"no reader", &finding.SourceLocation{File: "keys.py", StartLine: 1, EndLine: 1, StartColumn: n(21), EndColumn: n(25)}, nil, false, 0, 0, 1, 1},
		{"offset inside a character", &finding.SourceLocation{File: "keys.py", StartLine: 1, EndLine: 1, StartColumn: n(5), EndColumn: n(7)}, reader, false, 0, 0, 1, 1},
		{"offset past the line", &finding.SourceLocation{File: "keys.py", StartLine: 2, EndLine: 2, StartColumn: n(4), EndColumn: n(40)}, reader, false, 0, 0, 2, 2},
		{"unreadable line", &finding.SourceLocation{File: "keys.py", StartLine: 9, EndLine: 9, StartColumn: n(0), EndColumn: n(1)}, reader, false, 0, 0, 9, 9},
		{"line only", &finding.SourceLocation{File: "keys.py", StartLine: 1, EndLine: 1}, reader, false, 0, 0, 1, 1},
		{"location is not the reported one", &finding.SourceLocation{File: "keys.py", StartLine: 2, EndLine: 2, StartColumn: n(4), EndColumn: n(7)}, reader, false, 0, 0, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			region, ok := sarifColumnRegion(tc.loc, "keys.py", tc.reportedAt, tc.read)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (region %+v)", ok, tc.ok, region)
			}
			if ok && (region.StartLine != tc.startLine || region.StartColumn != tc.start || region.EndColumn != tc.end) {
				t.Fatalf("region = %+v, want columns %d..%d", region, tc.start, tc.end)
			}
		})
	}
}
