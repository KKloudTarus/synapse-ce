package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxSARIFSourceBytes bounds one file read for SARIF column conversion. It matches the AST sidecar's
// per-file limit, so any file a ranged finding came from fits.
const maxSARIFSourceBytes = 4 << 20

// sarifSourceLines returns a SARIFOptions.SourceLine reader over files below root. It reads each file at
// most once and caches its lines, so a report with many ranged findings in one file costs one read. A
// path that leaves root, an unreadable or oversized file, or a line past the end returns false, and the
// exporter then keeps the line-only region.
func sarifSourceLines(root string) func(file string, line int) (string, bool) {
	cache := map[string][]string{}
	return func(file string, line int) (string, bool) {
		lines, seen := cache[file]
		if !seen {
			lines = readSARIFSourceLines(root, file)
			cache[file] = lines
		}
		if line < 1 || line > len(lines) {
			return "", false
		}
		return lines[line-1], true
	}
}

func readSARIFSourceLines(root, file string) []string {
	rel := filepath.FromSlash(file)
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	path := filepath.Join(root, rel)
	if within, err := filepath.Rel(root, path); err != nil || within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSARIFSourceBytes+1))
	if err != nil || len(data) > maxSARIFSourceBytes {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	if len(lines) > 0 && lines[len(lines)-1] == "" && bytes.HasSuffix(data, []byte("\n")) {
		lines = lines[:len(lines)-1]
	}
	return lines
}
