package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// writeAccountingFixture writes files of inert Python. securityLines each yield exactly one security
// finding (a command-injection sink); qualityLines each yield exactly one maintainability finding.
func writeAccountingFixture(t *testing.T, dir string, files, securityLines, qualityLines int) {
	t.Helper()
	for f := range files {
		var b strings.Builder
		b.WriteString("import subprocess\n\ndef run(d):\n")
		for i := range securityLines {
			fmt.Fprintf(&b, "    subprocess.call(cmd%d, shell=True)\n", i)
		}
		for i := range qualityLines {
			fmt.Fprintf(&b, "    for k%d in d.keys():\n        pass\n", i)
		}
		name := filepath.Join(dir, fmt.Sprintf("m%02d.py", f))
		if err := os.WriteFile(name, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnalyzeSourceReportResultAccounting(t *testing.T) {
	type want struct {
		findings, retained, evaluated, notEvaluated, fileLimit, stopped, omitted int
		exact, truncated                                                         bool
	}
	cases := []struct {
		name                     string
		files, security, quality int
		want                     want
	}{
		{name: "zero results", files: 1, want: want{retained: 1, evaluated: 1, exact: true}},
		{name: "exact limit", files: maxFindings / maxFindingsPerFile, security: maxFindingsPerFile,
			want: want{findings: maxFindings, retained: 10, evaluated: 10, exact: true}},
		{name: "over the whole-report limit", files: maxFindings/maxFindingsPerFile + 1, security: maxFindingsPerFile,
			want: want{findings: maxFindings, retained: 11, evaluated: 10, notEvaluated: 1, truncated: true}},
		{name: "over the per-file security share", files: 1, security: maxFindingsPerFile + 10,
			want: want{findings: maxFindingsPerFile, retained: 1, evaluated: 1, fileLimit: 1, stopped: 1, omitted: 1, truncated: true}},
		// A share holding exactly its limit refused nothing, so the file is not counted at the per-file
		// share and the result is complete.
		{name: "quality share at exactly its limit", files: 1, quality: maxFindingsPerFile,
			want: want{findings: maxFindingsPerFile, retained: 1, evaluated: 1, exact: true}},
		// A quality share that refuses matches drops them and the file keeps being evaluated, so the file is
		// counted at the per-file share without stopping early.
		{name: "quality over the per-file share is counted exactly", files: 1, quality: maxFindingsPerFile + 7,
			want: want{findings: maxFindingsPerFile, retained: 1, evaluated: 1, fileLimit: 1, omitted: 7, exact: true, truncated: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeAccountingFixture(t, dir, tc.files, tc.security, tc.quality)
			first, err := New().AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			got := want{
				findings: len(first.Findings), retained: first.RetainedFiles, evaluated: first.EvaluatedFiles,
				notEvaluated: first.NotEvaluatedFiles, fileLimit: first.FileLimitFiles, stopped: first.StoppedEarlyFiles,
				omitted: first.OmittedFindings,
				exact:   first.OmissionsExact, truncated: first.Truncated,
			}
			if got != tc.want {
				t.Fatalf("accounting = %+v, want %+v", got, tc.want)
			}
			if first.FindingLimit != maxFindings {
				t.Fatalf("FindingLimit = %d, want %d", first.FindingLimit, maxFindings)
			}
			if first.RetainedFiles != first.EvaluatedFiles+first.NotEvaluatedFiles {
				t.Fatalf("retained %d != evaluated %d + not evaluated %d", first.RetainedFiles, first.EvaluatedFiles, first.NotEvaluatedFiles)
			}
			// The same tree must give the same retained results in the same order.
			second, err := New().AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatal("two scans of the same tree produced different reports")
			}
		})
	}
}
