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

// writeVBBudgetFixture writes one VB file. Each sql line yields one security finding (vb:sql-concat), each gc
// line one quality finding from the line rules (vb:gc-collect), and each catch block and disposable one quality
// finding from the contextual pass (vb:empty-catch, vb:idisposable-not-disposed).
func writeVBBudgetFixture(t *testing.T, dir string, sql, gc, catches, disposables int) {
	t.Helper()
	var b strings.Builder
	b.WriteString("Module M\nSub Run()\n")
	for i := range sql {
		fmt.Fprintf(&b, "    q%d = \"SELECT * FROM t WHERE id=\" & id%d\n", i, i)
	}
	for range gc {
		b.WriteString("    GC.Collect()\n")
	}
	for range catches {
		b.WriteString("    Try\n        Work()\n    Catch ex As IOException\n    End Try\n")
	}
	for i := range disposables {
		fmt.Fprintf(&b, "    Dim reader%d = New StreamReader(path)\n", i)
	}
	b.WriteString("End Sub\nEnd Module\n")
	if err := os.WriteFile(filepath.Join(dir, "m.vb"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The share is per class. A quality share that refuses a match drops and counts it while the file keeps
// being evaluated, so the file is counted at the share without stopping early; only a security share that
// refuses a match stops it. A share holding exactly its limit refused nothing and is not counted. The
// mixed-class case keeps 49 security and 50 quality results from one file with 12 exact omissions.
func TestVBContextualPassHonoursTheFileShare(t *testing.T) {
	type want struct {
		security, quality, contextual, omitted, fileLimit, stopped int
		truncated, exact                                           bool
	}
	cases := []struct {
		name                          string
		sql, gc, catches, disposables int
		want                          want
	}{
		{name: "under the share", catches: 10,
			want: want{quality: 10, contextual: 10, exact: true}},
		{name: "exactly the share", catches: maxFindingsPerFile,
			want: want{quality: maxFindingsPerFile, contextual: maxFindingsPerFile, exact: true}},
		{name: "contextual pass overflows the share", catches: maxFindingsPerFile + 10,
			want: want{quality: maxFindingsPerFile, contextual: maxFindingsPerFile, omitted: 10, fileLimit: 1, truncated: true, exact: true}},
		{name: "disposables overflow the share", disposables: maxFindingsPerFile + 4,
			want: want{quality: maxFindingsPerFile, contextual: maxFindingsPerFile, omitted: 4, fileLimit: 1, truncated: true, exact: true}},
		{name: "security findings do not shrink the quality share", sql: 5, catches: maxFindingsPerFile + 10,
			want: want{security: 5, quality: maxFindingsPerFile, contextual: maxFindingsPerFile, omitted: 10, fileLimit: 1, truncated: true, exact: true}},
		{name: "file already past the share before the pass", sql: maxFindingsPerFile - 1, gc: 2, catches: maxFindingsPerFile + 10,
			want: want{security: maxFindingsPerFile - 1, quality: maxFindingsPerFile, contextual: maxFindingsPerFile - 2, omitted: 12, fileLimit: 1, truncated: true, exact: true}},
		{name: "security share refuses a match and stops the file", sql: maxFindingsPerFile + 3, catches: 5,
			want: want{security: maxFindingsPerFile, omitted: 1, fileLimit: 1, stopped: 1, truncated: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeVBBudgetFixture(t, dir, tc.sql, tc.gc, tc.catches, tc.disposables)
			first, err := New().AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			var got want
			for _, f := range first.Findings {
				if isSecurityFinding(f) {
					got.security++
					continue
				}
				got.quality++
				if f.RuleID == "vb:empty-catch" || f.RuleID == "vb:idisposable-not-disposed" {
					got.contextual++
				}
			}
			got.omitted, got.fileLimit, got.stopped = first.OmittedFindings, first.FileLimitFiles, first.StoppedEarlyFiles
			got.truncated, got.exact = first.Truncated, first.OmissionsExact
			if got != tc.want {
				t.Fatalf("budget = %+v, want %+v", got, tc.want)
			}
			second, err := New().AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatal("a second scan of the same tree gave a different report")
			}
		})
	}
}
