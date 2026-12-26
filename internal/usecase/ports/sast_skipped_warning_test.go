package ports

import "testing"

func TestSASTSourceReportSkippedWarning(t *testing.T) {
	cases := []struct {
		name    string
		skipped int
		want    string
	}{
		{name: "negative", skipped: -1, want: ""},
		{name: "zero", skipped: 0, want: ""},
		{name: "one", skipped: 1, want: "static analysis skipped 1 vendored, minified or generated file(s)"},
		{name: "many", skipped: 42, want: "static analysis skipped 42 vendored, minified or generated file(s)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SASTSourceReport{SkippedFiles: tc.skipped}.SkippedWarning()
			if got != tc.want {
				t.Errorf("SASTSourceReport{SkippedFiles: %d}.SkippedWarning() = %q, want %q", tc.skipped, got, tc.want)
			}
		})
	}
}
