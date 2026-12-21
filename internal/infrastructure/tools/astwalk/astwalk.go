// Package astwalk is the source-tree walk + result model shared by the synapse-ast sidecar's CGO
// (tree-sitter) and CGO-free (stub) builds. The traversal, language detection and aggregation here are
// pure Go and build under any configuration; only the per-file parse step is language-aware and lives in
// the build-tagged parse_cgo.go / parse_nocgo.go files. Keeping tree-sitter behind the `cgo` build tag
// means `CGO_ENABLED=0 go build ./cmd/...` (the distroless-parity CI step) still compiles this binary.
package astwalk

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	enry "github.com/go-enry/go-enry/v2"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/notebook"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
)

// ErrUnavailable is returned by the FunctionsFor/MetricsFor entry points in a CGO-free build: no grammar
// backend is compiled in.
var ErrUnavailable = errors.New("astwalk: tree-sitter backend not available (built without cgo)")

// Result is the `functions` wire output: accurate function counts keyed by go-enry language name.
// Truncated marks incomplete traversal, including unreadable inputs.
type Result struct {
	Functions map[string]int `json:"functions"`
	Truncated bool           `json:"truncated,omitempty"`
}

// FunctionMetric is one function's size/complexity record. Line is 1-based; File is relative to the walk
// root. Cyclomatic is McCabe's measure (1 + decision points); Cognitive is the nesting-aware readability
// measure (see parse_cgo.go for the exact rules).
type FunctionMetric struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	Name       string `json:"name"`
	Language   string `json:"language"`
	Cyclomatic int    `json:"cyclomatic"`
	Cognitive  int    `json:"cognitive"`
}

// FileMetricCoverage records parse status and coverage for a source file in the metrics pass.
type FileMetricCoverage struct {
	File       string `json:"file"`
	Language   string `json:"language"`
	Supported  bool   `json:"supported"`
	Parsed     bool   `json:"parsed"`
	ParseError bool   `json:"parse_error,omitempty"`
}

// Metrics is the `metrics` wire output: one record per function, plus per-file coverage.
type Metrics struct {
	Functions []FunctionMetric     `json:"functions"`
	Files     []FileMetricCoverage `json:"files,omitempty"`
	Truncated bool                 `json:"truncated,omitempty"`
}

// Bug is one deterministic reliability defect found by the AST dataflow checks (deeper than the
// line-pattern rules): a rule id, the file:line it occurs at, and a human message.
type Bug struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Bugs is the `bugs` wire output.
type Bugs struct {
	Bugs      []Bug `json:"bugs"`
	Truncated bool  `json:"truncated,omitempty"`
}

// QualityFinding is one language-aware code-quality result emitted by the optional AST sidecar. Kind is
// quality, reliability, or sast; the caller promotes it using the same raw-analysis contract as Go rules.
type QualityFinding struct {
	Kind        string `json:"kind"`
	Rule        string `json:"rule"`
	CWE         string `json:"cwe,omitempty"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	// EndLine, StartColumn and EndColumn locate the exact source text a rule points at, when the rule
	// knows it. Columns are UTF-8 byte offsets within their line, zero-based and end-exclusive, matching
	// finding.SourceLocation. All three are absent for a rule that reports only a line.
	EndLine     int  `json:"end_line,omitempty"`
	StartColumn *int `json:"start_column,omitempty"`
	EndColumn   *int `json:"end_column,omitempty"`
}

// Quality is the `quality` wire output.
type Quality struct {
	Findings  []QualityFinding `json:"findings"`
	Truncated bool             `json:"truncated,omitempty"`
}

const (
	maxFileBytes     = 4 << 20
	maxNotebookBytes = 16 << 20
	maxFiles         = 200_000
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".venv": true, "venv": true, "__pycache__": true, "target": true, ".idea": true,
	".vscode": true, ".tox": true, ".hg": true, ".svn": true,
}

type sourceIssueReason string

const (
	sourceIssueUnreadable        sourceIssueReason = "unreadable"
	sourceIssueSymlink           sourceIssueReason = "symlink"
	sourceIssueOversized         sourceIssueReason = "oversized"
	sourceIssueBinary            sourceIssueReason = "binary"
	sourceIssueGenerated         sourceIssueReason = "generated"
	sourceIssueMalformedNotebook sourceIssueReason = "malformed_notebook"
)

type sourceIssue struct {
	Rel    string
	Reason sourceIssueReason
}

// walkSource traverses root and calls visit(rel, language, content) for each regular, non-vendored,
// non-binary source file (rel is the path relative to root). It follows no symlinks, bounds file size and
// count, and honors ctx cancellation, mirroring the codeinventory and enry adapters. Notebook code cells
// are presented as Python with a stable #cell-N path. truncated is true when a file was unreadable or the file cap tripped.
func walkSource(ctx context.Context, root string, visit func(rel, lang string, content []byte)) (truncated bool, err error) {
	coverage, err := walkSourceWithIssues(ctx, root, visit, nil)
	return coverage.fileLimit || coverage.unreadable, err
}

type walkCoverage struct {
	fileLimit  bool
	unreadable bool
}

// walkSourceWithIssues records unreadable subtrees for every consumer. Python facts also use the
// per-file callback to explain skipped Python and notebook candidates.
func walkSourceWithIssues(ctx context.Context, root string, visit func(rel, lang string, content []byte), report func(sourceIssue)) (coverage walkCoverage, err error) {
	if root == "" {
		return coverage, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		return coverage, err
	}
	if !info.IsDir() {
		return coverage, errors.New("astwalk: scan root must be a directory")
	}
	rootDir, err := os.OpenRoot(root)
	if err != nil {
		return coverage, err
	}
	defer func() { _ = rootDir.Close() }()
	files := 0
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		rel := normalizedWalkRelative(root, path)
		if err := ctx.Err(); err != nil {
			return err
		}
		if werr != nil {
			if path == root {
				return werr
			}
			coverage.unreadable = true
			reportPythonSourceIssue(report, rel, sourceIssueUnreadable)
			return nil
		}
		if d.IsDir() {
			if path == root {
				return fssecurity.CheckDirectorySearch(path)
			}
			if skipDirs[d.Name()] || enry.IsVendor(rel+"/") {
				return fs.SkipDir
			}
			if err := fssecurity.CheckDirectorySearch(path); err != nil {
				coverage.unreadable = true
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			reportPythonSourceIssue(report, rel, sourceIssueSymlink)
			return nil
		}
		if files++; files > maxFiles {
			coverage.fileLimit = true
			return fs.SkipAll
		}
		if enry.IsVendor(rel) || enry.IsDotFile(rel) {
			return nil
		}
		fi, lerr := rootDir.Lstat(filepath.FromSlash(rel))
		maxBytes := int64(maxFileBytes)
		if notebook.IsPath(path) {
			maxBytes = maxNotebookBytes
		}
		if lerr != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
			reason := sourceIssueUnreadable
			if lerr != nil {
				coverage.unreadable = true
			}
			if lerr == nil && fi.Size() > maxBytes {
				reason = sourceIssueOversized
			}
			reportPythonSourceIssue(report, rel, reason)
			return nil
		}
		f, err := fssecurity.OpenWalkFile(rootDir, filepath.FromSlash(rel), fi)
		if err != nil {
			coverage.unreadable = true
			reportPythonSourceIssue(report, rel, sourceIssueUnreadable)
			return nil
		}
		content, err := readWalkContent(f, fi.Size())
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			coverage.unreadable = true
			reportPythonSourceIssue(report, rel, sourceIssueUnreadable)
			return nil
		}
		if enry.IsGenerated(path, content) {
			reportPythonSourceIssue(report, rel, sourceIssueGenerated)
			return nil
		}
		if enry.IsBinary(content) {
			reportPythonSourceIssue(report, rel, sourceIssueBinary)
			return nil
		}
		if notebook.IsPath(path) {
			doc, err := notebook.Parse(content)
			if err != nil {
				reportPythonSourceIssue(report, rel, sourceIssueMalformedNotebook)
				return nil // malformed notebooks are source data, not scan failures
			}
			if !strings.EqualFold(doc.KernelLanguage, "python") {
				return nil
			}
			for _, cell := range doc.Cells {
				if cell.Type == "code" && strings.TrimSpace(cell.Source) != "" {
					visit(notebook.Location(rel, cell.Index), "Python", []byte(cell.Source))
				}
			}
			return nil
		}
		lang := enry.GetLanguage(filepath.Base(path), content)
		if strings.EqualFold(filepath.Ext(path), ".py") {
			lang = "Python"
		}
		if lang == "" {
			return nil
		}
		visit(rel, lang, content)
		return nil
	})
	return coverage, walkErr
}

// size has already passed the source or notebook limit. Read one extra byte to catch growth
// without allocating a second buffer or reading past the original size plus one.
func readWalkContent(r io.Reader, size int64) ([]byte, error) {
	buf := make([]byte, size+1)
	n, err := io.ReadFull(r, buf)
	if int64(n) == size && (err == io.EOF || err == io.ErrUnexpectedEOF) {
		return buf[:n], nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fs.ErrInvalid
}

func normalizedWalkRelative(root, target string) string {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return ""
	}
	return filepath.ToSlash(rel)
}

func reportPythonSourceIssue(report func(sourceIssue), rel string, reason sourceIssueReason) {
	if report == nil || rel == "" {
		return
	}
	lower := strings.ToLower(rel)
	if !strings.HasSuffix(lower, ".py") && !strings.HasSuffix(lower, ".ipynb") {
		return
	}
	report(sourceIssue{Rel: rel, Reason: reason})
}
