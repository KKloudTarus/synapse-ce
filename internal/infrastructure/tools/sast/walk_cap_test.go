package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// writeWalkCapTree writes n Python files that each hold one weak-hash call. WalkDir visits the root first
// and then the files in lexical order, so file i is entry i+2.
func writeWalkCapTree(t *testing.T, n int) string {
	t.Helper()
	root := t.TempDir()
	for i := range n {
		body := fmt.Sprintf("import hashlib\nh%d = hashlib.md5(data)\n", i)
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%03d.py", i)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func findingFiles(report ports.SASTSourceReport) []string {
	var files []string
	for _, f := range report.Findings {
		if !slices.Contains(files, f.File) {
			files = append(files, f.File)
		}
	}
	slices.Sort(files)
	return files
}

func walkCapNames(n int) []string {
	names := make([]string, n)
	for i := range n {
		names[i] = fmt.Sprintf("f%03d.py", i)
	}
	return names
}

// A tree larger than the walked-entry cap stops at the cap, says so, and still scans what it reached. Before
// the cap existed the walk visited every entry after the retained-source budget filled, so a ten-million-entry
// build tree scanned as the root was walked to the end.
func TestAnalyzeSourceStopsWalkingAtEntryCap(t *testing.T) {
	tests := []struct {
		name          string
		cap           int
		maxFiles      int
		wantFiles     []string
		wantCapped    bool
		wantTruncated bool
		wantUnscanned int
	}{
		{
			name: "over the cap keeps the entries before it", cap: 5, maxFiles: 100,
			wantFiles: walkCapNames(4), wantCapped: true, wantTruncated: true,
		},
		{
			// root plus 10 files is 11 entries: a cap equal to the tree size must not truncate.
			name: "exactly at the cap is complete", cap: 11, maxFiles: 100,
			wantFiles: walkCapNames(10),
		},
		{
			// One entry short of the tree: the last file is past the cap.
			name: "one entry short drops the last file", cap: 10, maxFiles: 100,
			wantFiles: walkCapNames(9), wantCapped: true, wantTruncated: true,
		},
		{
			// The budget holds one file; f001..f003 are reached and counted, f004 onward are past the cap.
			name: "unscanned count stops at the cap", cap: 5, maxFiles: 1,
			wantFiles: walkCapNames(1), wantCapped: true, wantTruncated: true, wantUnscanned: 3,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := writeWalkCapTree(t, 10)
			report, err := New().analyzeSource(context.Background(), root, tc.maxFiles, tc.cap, 1<<20)
			if err != nil {
				t.Fatalf("analyzeSource: %v", err)
			}
			if got := findingFiles(report); !slices.Equal(got, tc.wantFiles) {
				t.Errorf("scanned files = %v, want %v", got, tc.wantFiles)
			}
			if report.EntryCapReached != tc.wantCapped {
				t.Errorf("EntryCapReached = %v, want %v", report.EntryCapReached, tc.wantCapped)
			}
			if report.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v: a capped walk must never read as a clean result", report.Truncated, tc.wantTruncated)
			}
			if report.EntryCap != tc.cap {
				t.Errorf("EntryCap = %d, want %d", report.EntryCap, tc.cap)
			}
			if report.UnscannedFiles != tc.wantUnscanned {
				t.Errorf("UnscannedFiles = %d, want %d", report.UnscannedFiles, tc.wantUnscanned)
			}
		})
	}
}

// The public entry point uses the production cap, which an ordinary tree never reaches.
func TestAnalyzeSourceReportDefaultEntryCap(t *testing.T) {
	report, err := New().AnalyzeSourceReport(context.Background(), writeWalkCapTree(t, 3))
	if err != nil {
		t.Fatalf("AnalyzeSourceReport: %v", err)
	}
	if report.EntryCapReached || report.Truncated {
		t.Errorf("EntryCapReached=%v Truncated=%v for a 3-file tree", report.EntryCapReached, report.Truncated)
	}
	if report.EntryCap != maxWalkEntries {
		t.Errorf("EntryCap = %d, want %d", report.EntryCap, maxWalkEntries)
	}
	if got := findingFiles(report); !slices.Equal(got, walkCapNames(3)) {
		t.Errorf("scanned files = %v, want %v", got, walkCapNames(3))
	}
}
