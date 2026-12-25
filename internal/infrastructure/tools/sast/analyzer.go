// Package sast is a deterministic, pure-Go pattern scanner: it walks a source tree
// and flags high-signal weaknesses (weak crypto, hardcoded secrets/keys, insecure TLS config) by
// regex, emitting one finding per (file, line, rule). It NEVER executes anything and reads bounded
// (skips vendored/binary/oversized files, follows no symlinks), mirroring the go-enry library
// adapter (light pure-Go tools as in-process libraries).
package sast

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-enry/go-enry/v2"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/notebook"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxFileBytes     = 1 << 20 // skip files larger than 1 MiB (generated/data, not hand-written source)
	maxNotebookBytes = 16 << 20
	maxSourceFiles   = 100_000 // cap retained source units; each notebook code cell is one unit
	maxLineBytes     = 4096    // skip minified/blob lines
	// maxFindings caps unique hits so a hostile or huge tree cannot flood the report.
	//
	// It stays at 500 deliberately, and the measurement is worth recording because the obvious change is a
	// trap. Raising the retained-source budget on a 26,672-file monorepo cut the unscanned count to 4,942 for
	// 21 extra seconds (296s to 317s), and the finding count stayed at exactly 500: this cap, not the budget,
	// is what binds there. Raising it to 10,000 took the same scan past 1,800 seconds before it was abandoned,
	// because the cap is also what stops the rules running once the report is full, so lifting it makes every
	// remaining file match every rule. Past the default ten-minute stage budget the stage is cut and reports a
	// lower bound anyway, which is worse than an honest 500 with the truncation stated. A higher cap needs the
	// matcher to get cheaper first, not a bigger number.
	maxFindings        = ports.DefaultSASTMaxFindings
	maxFindingsPerFile = ports.DefaultSASTMaxFindingsPerFile // per-file share of the budget so one huge file can't consume it all

	// maxWalkEntries bounds the tree entries the walk visits, matching the misconfig scanner's maxEntries.
	// The retained-source caps stop holding files, but without this the walk kept visiting and counting
	// every entry after them, so a build tree with ten million entries scanned as the root was walked to
	// the end. Reaching it stops the walk and marks the report truncated.
	maxWalkEntries = 1_000_000

	// Minified/bundled-content probe. A generated bundle is not hand-written source: every hit in it
	// is noise, and a single 200 KB line burns the whole finding budget.
	maxMinifiedLineBytes = 50 << 10 // one line this long ⇒ bundled/minified, skip the file
	minifiedProbeLines   = 20       // lines sampled for the average-line-length probe
	minifiedMinLines     = 10       // fewest lines the ordinary average-line-length probe will judge
	// minifiedShortAvgLineBytes is the average a file with fewer lines than minifiedMinLines must
	// exceed to count as minified. Well above anything hand-written, so a short file holding one
	// long constant is still scanned.
	minifiedShortAvgLineBytes = 1500
	bannerProbeLines          = 15 // lines sampled for a distributed-library banner
	// assetBundleLineBytes marks a web asset under an asset directory as build output. Well below
	// maxMinifiedLineBytes, because this test is scoped to asset trees rather than to all source.
	assetBundleLineBytes = 4 << 10
	minifiedAvgLineBytes = 500 // average length over the probe that marks a file minified
	generatedProbeLines  = 3   // lines sampled for the "Code generated … DO NOT EDIT" banner
)

// skipDirs are heavy vendored/build trees never worth scanning for first-party weaknesses.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".venv": true, "venv": true, "__pycache__": true, "target": true, ".idea": true, ".tox": true,
	"bower_components": true, "third_party": true, "thirdparty": true, "third-party": true,
}

// SkipDir reports whether the analyzer skips a directory with this name below the scan root, so a
// preflight can tell which unreadable directories hide source the analyzer would read.
func SkipDir(name string) bool { return skipDirs[name] }

// assetDirs hold BOTH first-party source and vendored/bundled web assets: a Rails app/assets, a
// Django static/, a Next.js public/. Skipping the directory outright would drop real first-party
// code (Ruby helpers under app/assets, Python under static/), so the skip is narrowed twice: to
// files that are themselves web assets, AND to files that also sit in a directory naming them as
// third-party or build output — see vendoredAssetFile.
//
// An earlier version skipped every .js under these directories. That is where a Flask or Django
// application keeps its OWN scripts, so a hand-written static/js/app.js was dropped along with the
// vendored jQuery copy, and the report still said the scan was complete. A machine-produced bundle
// that does not live in one of the vendor directories is still caught by looksMinified.
var assetDirs = map[string]bool{"static": true, "assets": true, "public": true}

// vendorDirs name a directory whose contents are third-party or build output whatever the file is
// called. These are the segments that make a web asset under an assetDirs tree skippable.
var vendorDirs = map[string]bool{
	"vendor": true, "vendors": true, "node_modules": true, "bower_components": true,
	"dist": true, "build": true, "third_party": true, "thirdparty": true, "external": true,
}

// A distributed JavaScript library announces itself in its header, and the announcement has a
// recognisable shape: a licence, plus something that identifies the project, such as a version or a
// home page. Matching a bare copyright line is not enough, because that is also the most common
// header on FIRST-PARTY corporate source, and skipping those is the exact failure this whole
// heuristic exists to avoid.
//
// The residual error is real and runs both ways. A first-party file that carries a full open-source
// header, version and project URL included, is skipped; a vendored file copied in with its header
// stripped is scanned. Neither is silent: an excluded file is counted in SkippedFiles and surfaced
// as a scan warning, so the reader can see the scan did not cover the whole tree.
var (
	// bannerLicenceRe is distribution language, or the name of a licence.
	bannerLicenceRe = regexp.MustCompile(`(?i)(licen[sc]ed under|released under|dual licen[sc]ed|\bMIT\b|\bGPL|\bBSD\b|\bISC\b|Apache License|Mozilla Public)`)
	// bannerCopyrightRe is an ownership line.
	bannerCopyrightRe = regexp.MustCompile(`(?i)(copyright\s+(?:\(c\)|©|\d{4})|\(c\)\s*\d{4}|all rights reserved)`)
	// bannerProjectRe identifies the project rather than its owner: a release version or a home page.
	bannerProjectRe = regexp.MustCompile(`(?i)(\bv\d+\.\d+(?:\.\d+)?\b|https?://)`)
	// bannerTagRe is a documentation tag only a distributed package writes.
	bannerTagRe = regexp.MustCompile(`(?i)@(?:license|copyright)\b`)
)

// thirdPartyBanner reports whether the head of the file declares it as a distributed library.
//
// Markers are accumulated across the whole head comment rather than required on one line, because a
// real library header spreads them over several: the project and version on one, the home page on
// the next, the copyright below that. Only comment text counts, and lines inside a block comment
// count whether or not they carry a leading star, which is how most such headers are written.
func thirdPartyBanner(lines []string) bool {
	var licence, copyright, project bool
	inBlock := false
	for _, line := range lines[:min(len(lines), bannerProbeLines)] {
		trimmed := strings.TrimSpace(line)
		commented := inBlock ||
			strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") ||
			strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#")
		if strings.Contains(trimmed, "/*") {
			inBlock = true
		}
		if strings.Contains(trimmed, "*/") {
			inBlock = false
		}
		if !commented {
			continue
		}
		if bannerTagRe.MatchString(trimmed) {
			return true
		}
		licence = licence || bannerLicenceRe.MatchString(trimmed)
		copyright = copyright || bannerCopyrightRe.MatchString(trimmed)
		project = project || bannerProjectRe.MatchString(trimmed)
	}
	return (licence || copyright) && project
}

// requestSinkRules are the rules whose evidence is "request data reaches a sink" but whose sink pattern
// alone (a file open, a formatted write, a shell-quoted command operand) is everyday code. They run only in files that handle requests.
var requestSinkRules = map[string]bool{
	"reflected-response-write":       true,
	"path-traversal-file-access":     true,
	"python-quoted-option-injection": true,
}

// requestContextRe marks a file as request-handling: an HTTP framework import or type, a request
// object, or a superglobal. Matched once per file, across languages.
var requestContextRe = regexp.MustCompile(`(?i)(?:"net/http"|http\.Request\b|http\.ResponseWriter|gin\.Context|echo\.Context|fiber\.Ctx|chi\.|httprouter\.|gorilla/mux|` +
	`\br\.URL\b|URL\.Query\(|\.FormValue\(|\.PostFormValue\(|\.PathValue\(|\bc\.(?:Query|Param|PostForm)\(|getParameter\(|` +
	`\breq\.(?:query|params|body|headers|url|path)|\brequest\.(?:args|form|files|values|GET|POST|json|body|params|query)|\bparams\[|\$_(?:GET|POST|REQUEST|FILES)|` +
	`HttpServletRequest|@RequestParam|@PathVariable|@RequestBody|@QueryParam|` +
	`require\(['"](?:express|koa|fastify|hapi)['"]|from ['"](?:express|koa|fastify|next/server|@nestjs/common)['"]|` +
	`from flask import|from django|from fastapi|from starlette|ActionController|Rack::Request)`)

func requestContextFile(lines []string) bool {
	for _, line := range lines {
		if requestContextRe.MatchString(line) {
			return true
		}
	}
	return false
}

// bundledAssetLine reports whether any line is long enough to mark the file as build output. It is
// applied only to web assets under an asset directory, never to first-party source elsewhere: a
// generated loader carries lines of many kilobytes, and the scanner's own per-line cap would read
// only the first few thousand bytes of one anyway, so what it reports about such a file is noise.
func bundledAssetLine(lines []string) bool {
	for _, line := range lines {
		if len(line) >= assetBundleLineBytes {
			return true
		}
	}
	return false
}

// webAssetExts are the browser-asset file types the assetDirs narrowing applies to.
var webAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".css": true, ".scss": true, ".sass": true, ".less": true, ".map": true,
}

var skipExts = map[string]bool{
	".log": true, ".map": true,
	// Prose. A Go snippet quoted in a changelog is documentation; the rules that match it are written
	// for source files.
	".md": true, ".markdown": true, ".rst": true, ".adoc": true,
}

// skipSuffixes are compound extensions filepath.Ext cannot express: it returns ".js" for
// "jquery.min.js", so a ".min.js" entry in skipExts never matched. Suffixes are checked first.
var skipSuffixes = []string{
	".min.js", ".min.mjs", ".min.css", ".bundle.js", ".bundle.css", ".pack.js", "-min.js",
}

// ReadsSize reports whether SAST opens a regular candidate of this size.
func ReadsSize(path string, size int64) bool {
	if notebook.IsPath(path) {
		return size > 0 && size <= maxNotebookBytes
	}
	return size > 0 && size <= maxFileBytes
}

// SkipFile reports whether the file name alone disqualifies a path from scanning.
func SkipFile(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range skipSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return skipExts[filepath.Ext(name)]
}

// vendoredAssetFile reports whether rel is a web asset living under an assetDirs directory AND in a
// vendor or build-output directory. Both halves are required: a .js under static/ is first-party
// until something in its path says otherwise.
func vendoredAssetFile(rel, ext string, lines []string) bool {
	if !webAssetExts[ext] {
		return false
	}
	segs := strings.Split(rel, "/")
	dirs := segs[:max(len(segs)-1, 0)]
	var underAssets bool
	for _, seg := range dirs {
		if assetDirs[strings.ToLower(seg)] {
			underAssets = true
			break
		}
	}
	if !underAssets {
		return false
	}
	if thirdPartyBanner(lines) || bundledAssetLine(lines) {
		return true
	}
	for _, seg := range dirs {
		if vendorDirs[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// looksMinified reports whether the content is a machine-produced bundle rather than hand-written
// source: one enormous line, or a very high average line length over the first lines.
func looksMinified(lines []string) bool {
	for _, line := range lines {
		if len(line) >= maxMinifiedLineBytes {
			return true
		}
	}
	probe := min(len(lines), minifiedProbeLines)
	if probe == 0 {
		return false // no content to judge; the caller already skips empty files, so this is a guard
	}
	total := 0
	for _, line := range lines[:probe] {
		total += len(line)
	}
	average := total / probe
	if probe < minifiedMinLines {
		// Too few lines to apply the ordinary threshold: a three-line file holding one long
		// constant averages well over it and is plainly hand-written. A short file whose lines
		// average this much, though, is a bundle collapsed onto one or two lines, which no
		// human writes.
		return average > minifiedShortAvgLineBytes
	}
	return average > minifiedAvgLineBytes
}

// generatedBannerRe matches the conventional generated-source banner (Go's is normative, other
// generators copy it). A finding in generated code is not actionable: the fix belongs in the
// generator, and the file is rewritten on the next run.
var generatedBannerRe = regexp.MustCompile(`Code generated .* DO NOT EDIT`)

// isGeneratedSource reports whether the banner appears in the first lines of the file.
func isGeneratedSource(lines []string) bool {
	for _, line := range lines[:min(len(lines), generatedProbeLines)] {
		if generatedBannerRe.MatchString(line) {
			return true
		}
	}
	return false
}

// The oversized patterns are looser than generatedBannerRe. They are only used for a file over maxFileBytes,
// which no rule reads either way, to decide whether leaving it out is worth a gap.
var (
	// oversizedGeneratedRe needs a statement about the file, so a comment on auto-generated IDs does not match.
	oversizedGeneratedRe = regexp.MustCompile(`(?i)@generated\b` +
		`|\bthis (?:file|code|source|module|parser) (?:is|was|has been) auto(?:matically)?[- ]?generated\b` +
		`|^\W*auto(?:matically)?[- ]?generated(?: (?:by|from|with|using|file|code|source)\b|\W*$)` +
		`|\bgenerated\b.*\bdo not (?:edit|modify)\b|\bdo not (?:edit|modify)\b.*\bgenerated\b` +
		`|\bthis file is an amalgamation\b`)
	notGeneratedRe = regexp.MustCompile(`(?i)\b(?:not|never) (?:been )?(?:auto(?:matically)?[- ]?)?generated\b`)
	// oversizedVendorDirs are the names of package manager directories that skipDirs does not have. A name such
	// as "external", "cache" or a lower-case "pods" is also used for first-party code.
	oversizedVendorDirs = map[string]bool{"deps": true, "Godeps": true, "vendors": true, "Pods": true, "Carthage": true}
)

// excludedOversized reports whether a file over maxFileBytes is third-party or generated, judged by its path
// and its first lines.
func excludedOversized(rel string, lines []string) bool {
	for _, line := range lines[:min(len(lines), bannerProbeLines)] {
		if oversizedGeneratedRe.MatchString(line) && !notGeneratedRe.MatchString(line) {
			return true
		}
		// The tree-sitter generator wrote no banner for a long time.
		if path.Base(rel) == "parser.c" && strings.HasPrefix(line, "#define LANGUAGE_VERSION ") {
			return true
		}
	}
	return oversizedVendorPath(rel) || enry.IsGenerated(rel, []byte(strings.Join(lines, "\n")))
}

func oversizedVendorPath(rel string) bool {
	return slices.ContainsFunc(strings.Split(path.Dir(rel), "/"), func(dir string) bool { return oversizedVendorDirs[dir] })
}

// Analyzer is the pure-Go pattern-SAST adapter.
type Analyzer struct {
	rules []rule
	byID  map[string]*rule
	// sourceBudget is the bytes of source retained for cross-file context analysis. Zero means the default.
	sourceBudget int64
	// findingBudget is the whole-report and per-file finding cap. The zero value means the defaults.
	findingBudget ports.SASTFindingBudget
	// scope, when set, limits the findings the report keeps and the budget counts to the lines a caller can
	// act on. Nil means the whole tree.
	scope FindingScope
	// oversizedScope, when set, limits which files over the size limit make the report incomplete.
	oversizedScope FindingScope
	// noJSLineMemo turns off the per-file reuse of JavaScript rule results, so tests can compare the two.
	noJSLineMemo bool
}

// FindingScope restricts an analysis to part of the tree, such as the lines a change introduced. The whole
// tree is still walked, so cross-file context is unchanged; only findings inside the scope are kept and
// counted against the finding budget, and only a cap that could hide an in-scope finding marks the report
// truncated.
type FindingScope interface {
	// IncludesFile reports whether any finding in the file can be inside the scope. It may over-include.
	IncludesFile(rel string) bool
	// IncludesLine reports whether a finding at rel:line is inside the scope.
	IncludesLine(rel string, line int) bool
}

type sourceFile struct {
	Path         string
	Rel          string
	Lines        []string
	ContextLines []string
	Ext          string
}

// New returns an analyzer with the built-in tier-1 rule set.
func New() *Analyzer {
	rules := canonicalBuiltinRules(builtinRules())
	a := &Analyzer{rules: rules, byID: make(map[string]*rule, len(rules)), sourceBudget: defaultSourceBudget()}
	for i := range a.rules {
		a.byID[a.rules[i].id] = &a.rules[i]
	}
	return a
}

// WithSourceBudget raises or lowers the bytes of source the analyzer retains for cross-file context.
//
// The default is derived from the memory this process may use (see budget.go), so it is one eighth of the
// cgroup limit or the host total, floored at the historical 64 MiB and capped at 512 MiB. A value of zero or
// less keeps that default, because a budget of nothing would silently scan nothing.
func (a *Analyzer) WithSourceBudget(bytes int64) *Analyzer {
	if bytes > 0 {
		a.sourceBudget = bytes
	}
	return a
}

// WithFindingBudget sets the whole-report and per-file finding cap. A budget outside the bounds of
// ports.SASTFindingBudget.Validate is refused, because a cap of nothing would silently report nothing and an
// unbounded one makes every remaining file match every rule.
func (a *Analyzer) WithFindingBudget(b ports.SASTFindingBudget) (*Analyzer, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	a.findingBudget = b
	return a, nil
}

// WithScope returns a copy of the analyzer that keeps and counts only findings inside scope. The receiver
// is unchanged, so one analyzer can serve scoped and unscoped callers.
func (a *Analyzer) WithScope(scope FindingScope) *Analyzer {
	scoped := *a
	scoped.scope = scope
	return &scoped
}

// WithOversizedScope returns a copy of the analyzer that analyzes the whole tree, but reports a file over the
// size limit as unscanned only when it is inside scope. A large file that a change does not touch then does not
// make the analysis of that change incomplete.
func (a *Analyzer) WithOversizedScope(scope FindingScope) *Analyzer {
	scoped := *a
	scoped.oversizedScope = scope
	return &scoped
}

// findings is the finding budget, falling back to the defaults for a zero-valued Analyzer.
func (a *Analyzer) findings() ports.SASTFindingBudget {
	if a.findingBudget.Total > 0 && a.findingBudget.PerFile > 0 {
		return a.findingBudget
	}
	return ports.DefaultSASTFindingBudget()
}

func (a *Analyzer) fileInScope(rel string) bool { return a.scope == nil || a.scope.IncludesFile(rel) }

func (a *Analyzer) lineInScope(rel string, line int) bool {
	return a.scope == nil || a.scope.IncludesLine(rel, line)
}

var (
	_ ports.SASTAnalyzer       = (*Analyzer)(nil)
	_ ports.SASTSourceReporter = (*Analyzer)(nil)
)

// Name identifies the analyzer (recorded as the finding's source/provenance).
func (a *Analyzer) Name() string { return "synapse-pattern-sast" }

// AnalyzeSource walks root and returns deterministic SAST findings, oldest-path first. It honors ctx
// cancellation and never aborts the whole scan on a single unreadable file. Callers that need to
// know whether a safety cap cut the scan short use AnalyzeSourceReport.
func (a *Analyzer) AnalyzeSource(ctx context.Context, root string) ([]ports.SASTRawFinding, error) {
	report, err := a.analyzeSource(ctx, root, maxSourceFiles, maxWalkEntries, a.budget())
	return report.Findings, err
}

// AnalyzeSourceReport is AnalyzeSource plus the honest completeness flag: Truncated is true when a
// safety cap (per-file finding budget, whole-tree finding budget, retained-source budget, walked-entry
// cap, a source file over the size limit, or an oversized line) stopped the scan, so Findings is a lower bound
// and must not back a clean result.
func (a *Analyzer) AnalyzeSourceReport(ctx context.Context, root string) (ports.SASTSourceReport, error) {
	return a.analyzeSource(ctx, root, maxSourceFiles, maxWalkEntries, a.budget())
}

// budget is the retained-source budget, falling back to the derived default for a zero-valued Analyzer.
func (a *Analyzer) budget() int64 {
	if a.sourceBudget > 0 {
		return a.sourceBudget
	}
	return defaultSourceBudget()
}

func (a *Analyzer) analyzeSource(ctx context.Context, root string, maxFiles, maxEntries int, maxBytes int64) (ports.SASTSourceReport, error) {
	if root == "" {
		return ports.SASTSourceReport{}, nil
	}
	var files []sourceFile
	var retainedBytes int64
	truncated := false
	// skippedFiles counts the files the walk excluded as vendored, minified or generated. The count
	// is reported rather than folded into Truncated: excluding a bundle is a scope decision, and a
	// flag that is true for every real repository tells the caller nothing.
	skippedFiles := 0
	// unscannedFiles counts files the walk reached but could NOT retain, because the source budget was
	// already full. They differ from skippedFiles, which are files deliberately excluded as vendored,
	// minified or generated.
	unscannedFiles := 0
	// walked counts every entry the walk visits. Past maxEntries the walk stops, so unscannedFiles
	// becomes a lower bound: the files beyond the cap were neither scanned nor counted.
	walked := 0
	entryCapReached := false
	runtimeSourcesComplete := true
	// unreadable names what the walk would have scanned and could not read: a directory it could not list, or
	// a file it could not stat or open. Every rule reports nothing there, so the report has to say where.
	var unreadable ports.UnreadablePaths
	// oversized names the source files over the size limit. They count as unscanned in the report, but not in
	// unscannedFiles, which also decides whether the cross-file JavaScript context is usable.
	var oversized ports.UnreadablePaths
	noteOversized := func(rel string) {
		if a.fileInScope(rel) && (a.oversizedScope == nil || a.oversizedScope.IncludesFile(rel)) {
			truncated = true
			oversized.Add(rel)
		}
	}
	// languages records admission and evaluation separately per source language, so an admitted file
	// that no language rule inspected is reported as such instead of reading as covered.
	languages := newLanguageTally()
	appendFile := func(file sourceFile, bytes int64) bool {
		if len(files) >= maxFiles || bytes > maxBytes-retainedBytes {
			languages.admit(file.Ext, file.Path, false)
			// The tree outgrew the retained-source budget. Saying only "lower bound" leaves the reader
			// unable to judge how much was missed: a 2.1 GB monorepo holds 163 MiB of source against a
			// 64 MiB budget, so roughly 60% of it went unscanned and every rule reported nothing there.
			// Counting the dropped files turns that into a number the reader can act on.
			// A file outside the caller's scope cannot hold a finding it would keep, so dropping it is
			// counted but does not make the in-scope result a lower bound.
			truncated = truncated || a.fileInScope(file.Rel)
			unscannedFiles++
			return false
		}
		files = append(files, file)
		retainedBytes += bytes
		languages.admit(file.Ext, file.Path, true)
		return true
	}
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return fmt.Errorf("walk source root: %w", err)
			}
			// Skip the entry and keep scanning the rest of the tree, but name it: a directory the walk
			// could not list hides every file under it. Directories the analyzer skips by name never get
			// here, since WalkDir asks before it reads them.
			runtimeSourcesComplete = false
			unreadable.Add(relPath(root, path))
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		walked++
		if walked > maxEntries {
			entryCapReached = true
			truncated = true
			return filepath.SkipAll
		}
		if d.IsDir() {
			if path == root {
				return fssecurity.CheckDirectorySearch(path)
			}
			if skipDirs[d.Name()] { // the root's own name (a checkout called build/) is not a vendored tree
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // never follow symlinks/devices
			if jsRuntimeContextSource(path) {
				runtimeSourcesComplete = false
			}
			return nil
		}
		if SkipFile(path) {
			if jsRuntimeContextSource(path) {
				runtimeSourcesComplete = false
			}
			// Counted like every other policy exclusion. A .min.js dropped on its name is exactly
			// as invisible to the reader as one dropped on its content, so the report must say so.
			skippedFiles++
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if notebook.IsPath(path) {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				unreadable.Add(rel)
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if info.Size() > maxNotebookBytes {
				if oversizedVendorPath(rel) {
					skippedFiles++
				} else {
					noteOversized(rel)
				}
			}
			if !ReadsSize(path, info.Size()) {
				return nil
			}
			data, readErr := os.ReadFile(path) // #nosec G304 -- regular, size-capped file from WalkDir under root
			if readErr != nil {
				unreadable.Add(rel)
				return nil
			}
			doc, parseErr := notebook.Parse(data)
			if parseErr != nil {
				return nil
			}
			if strings.EqualFold(doc.KernelLanguage, "python") {
				for _, cell := range doc.Cells {
					if err := ctx.Err(); err != nil {
						return err
					}
					if cell.Type == "code" {
						appendFile(sourceFile{Path: path, Rel: notebook.Location(rel, cell.Index), Lines: strings.Split(cell.Source, "\n"), Ext: ".py"}, int64(len(cell.Source)))
					}
				}
			}
			return nil
		}
		lines, readErr := readSourceLines(ctx, path)
		if errors.Is(readErr, errSourceUnreadable) {
			if info, statErr := os.Lstat(path); statErr == nil && info.Size() > maxFileBytes && oversizedVendorPath(rel) {
				skippedFiles++ // left out at any permission
				return nil
			}
			unreadable.Add(rel)
			lines, readErr = nil, nil
		}
		tooLarge := errors.Is(readErr, errSourceOversized)
		if readErr != nil && !tooLarge {
			return readErr
		}
		if len(lines) == 0 {
			if jsRuntimeContextSource(path) {
				runtimeSourcesComplete = false
			}
			return nil
		}
		ext := sastSourceExt(path)
		if vendoredAssetFile(rel, ext, lines) || looksMinified(lines) || isGeneratedSource(lines) || tooLarge && excludedOversized(rel, lines) {
			if jsRuntimeContextSource(path) {
				runtimeSourcesComplete = false
			}
			// Report the exclusion. Dropping a file and still returning a complete-looking
			// report is the failure mode a scanner must never have: the caller cannot tell a
			// clean tree from an unscanned one, and --fail-on passes either way.
			skippedFiles++
			return nil
		}
		if tooLarge {
			if jsRuntimeContextSource(path) {
				runtimeSourcesComplete = false
			}
			languages.admit(ext, path, false)
			noteOversized(rel)
			return nil
		}
		contextLines := lines
		if phpExts[ext] {
			contextLines, _ = phpContextLines(ext, lines, phpLineViews(ext, rel, lines))
		}
		appendFile(sourceFile{Path: path, Rel: rel, Lines: lines, ContextLines: contextLines, Ext: ext}, sourceLinesBytes(lines))
		return nil
	})
	if walkErr != nil {
		return ports.SASTSourceReport{}, walkErr
	}

	project, err := buildProjectContext(ctx, files)
	if err != nil {
		return ports.SASTSourceReport{}, err
	}
	// Both maps come from the same traversal, so an incomplete one makes both unsafe. Leaving
	// jsServerFiles populated meant a file dropped for being unreadable could remove the server cue
	// from a file that WAS scanned, and the fail-open branch that reads a nil map was unreachable.
	if !runtimeSourcesComplete || unscannedFiles > 0 || entryCapReached {
		project.jsBrowserFiles = nil
		project.jsServerFiles = nil
	}
	// The report budget is spent on SECURITY findings before code-quality ones. Walk order alone used to
	// decide, and on a real 971-file Spring service that meant 417 low-severity code smells consumed the
	// budget and a CWE-327 weak-hash call in a later directory was never reported. The scan said so (the
	// caller gets Truncated and a lower-bound warning), but an honest lower bound that drops the security
	// finding and keeps "print used instead of a logger" is still spending the budget on the wrong thing.
	//
	// Both buckets are filled across the WHOLE tree, so no file is left unscanned for want of budget; only
	// the quality bucket is trimmed at the end, and only once security has taken what it needs.
	// Pre-allocated to the old cap rather than the new one: almost every repository stays far below it, and
	// reserving 10,000 slots per scan would cost more than the growth it saves.
	budget := a.findings()
	security := make([]ports.SASTRawFinding, 0, maxFindings)
	quality := make([]ports.SASTRawFinding, 0, maxFindings)
	seen := make(map[string]bool, maxFindings)
	droppedQuality := false
	// Result accounting: how much of the retained input the rules evaluated, and how many matches were
	// dropped. omitted is exact until a file is abandoned early or a line or statement limit is hit.
	evaluated, fileLimitFiles, stoppedFiles, omitted := 0, 0, 0, 0
	omissionsExact := true
	inScopeFiles := 0
	for _, file := range files {
		if a.fileInScope(file.Rel) {
			inScopeFiles++
		}
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return ports.SASTSourceReport{}, err
		}
		if !a.fileInScope(file.Rel) {
			// Retained for cross-file context only: nothing in it can be kept, so it spends no budget.
			continue
		}
		// The per-file cap is applied BEFORE the tree-wide one so a single generated or vendored file
		// that matches thousands of times cannot spend the whole report budget on itself.
		limit := min(budget.PerFile, budget.Total-len(security))
		if limit <= 0 {
			// Security alone has filled the report. Anything further would be dropped, so stop rather
			// than pay to scan it, and say the result is a lower bound.
			truncated = true
			break
		}
		hits, status, scanErr := a.scanLines(ctx, file.Rel, file.Ext, file.Lines, project, seen, limit)
		if scanErr != nil {
			return ports.SASTSourceReport{}, scanErr
		}
		languages.evaluate(file.Ext, file.Path, status)
		evaluated++
		if status.findingsTruncated {
			fileLimitFiles++
		}
		if status.stoppedEarly {
			stoppedFiles++
			omitted++ // Count the refused match that stopped the file.
		}
		omitted += status.droppedQuality
		if status.stoppedEarly || status.lineLimitReached || status.statementLimitReached {
			omissionsExact = false
		}
		for _, hit := range hits {
			if isSecurityFinding(hit) {
				security = append(security, hit)
				continue
			}
			if len(quality) < budget.Total {
				quality = append(quality, hit)
			} else {
				droppedQuality = true
				omitted++
			}
		}
		truncated = truncated || status.findingsTruncated || status.lineLimitReached || status.statementLimitReached
	}
	if evaluated < inScopeFiles {
		omissionsExact = false
	}
	if err := ctx.Err(); err != nil {
		return ports.SASTSourceReport{}, err
	}
	out := security
	if room := budget.Total - len(out); room > 0 {
		if room < len(quality) {
			droppedQuality = true
			omitted += len(quality) - room
			quality = quality[:room]
		}
		out = append(out, quality...)
	} else if len(quality) > 0 {
		droppedQuality = true
		omitted += len(quality)
	}
	return ports.SASTSourceReport{
		Findings:          dedupeFindings(out),
		Truncated:         truncated || droppedQuality,
		SkippedFiles:      skippedFiles,
		UnscannedFiles:    unscannedFiles + oversized.Total,
		OversizedFiles:    oversized,
		SourceBudget:      maxBytes,
		EntryCapReached:   entryCapReached,
		EntryCap:          maxEntries,
		Unreadable:        unreadable,
		RetainedFiles:     inScopeFiles,
		EvaluatedFiles:    evaluated,
		NotEvaluatedFiles: inScopeFiles - evaluated,
		FileLimitFiles:    fileLimitFiles,
		StoppedEarlyFiles: stoppedFiles,
		FindingLimit:      budget.Total,
		OmittedFindings:   omitted,
		OmissionsExact:    omissionsExact,
		Languages:         languages.report(a),
	}, nil
}

// relPath is path relative to root for a report, or path itself when it does not sit under root.
func relPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return rel
}

// errSourceUnreadable reports a file the walk listed but could not stat or open: permission denied, or a
// directory the walk can list but not search. It is a coverage gap, never a scan failure.
var errSourceUnreadable = errors.New("source file could not be read")

// errSourceOversized reports a source-language file over maxFileBytes. The lines returned with it are the head
// of the file, enough to tell a bundle or a generated file from one that somebody wrote.
var errSourceOversized = errors.New("source file is over the size limit")

func sourceLinesBytes(lines []string) int64 {
	var total int64
	for _, line := range lines {
		total += int64(len(line) + 1)
	}
	return total
}

// readSourceLines reads one file (bounded, binary-skipping) and returns source lines. For a source-language file
// over the size limit it returns the head of the file with errSourceOversized.
func readSourceLines(ctx context.Context, path string) ([]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errSourceUnreadable // the caller only records the path; a wrapped cause would cost 5 allocations per file
	}
	ext := sastSourceExt(path)
	// JSP holds Java code, but has no row in the language coverage.
	oversized := info.Size() > maxFileBytes && (sourceLanguageExts[ext] != "" || ext == ".jsp")
	if !ReadsSize(path, info.Size()) && !oversized {
		return nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- path is from WalkDir under the acquired workspace root, verified a regular (non-symlink) file via d.Type().IsRegular() + os.Lstat
	if err != nil {
		return nil, errSourceUnreadable
	}
	defer func() { _ = f.Close() }()

	// Binary sniff: a NUL byte in the first chunk ⇒ not source, skip.
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return nil, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil
	}

	var src io.Reader = f
	if oversized {
		src = io.LimitReader(f, maxFileBytes-1) // one byte less than the scanner's buffer, so one long line still fits
	}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), maxFileBytes)
	var lines []string
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, nil
	}
	if oversized {
		return lines, errSourceOversized
	}
	return lines, nil
}

type scanStatus struct {
	findingsTruncated     bool
	lineLimitReached      bool
	statementLimitReached bool
	// droppedQuality counts quality matches the per-file share refused. The file keeps being scanned, so
	// the count is exact.
	droppedQuality int
	// stoppedEarly is set when the per-file security share filled and the file was abandoned, so matches
	// after that point were never counted.
	stoppedEarly bool
}

// scanLines applies rules to an already-read source file. The shared seen set makes the
// finding cap count unique physical findings rather than repeated line/multiline passes.
func (a *Analyzer) scanLines(ctx context.Context, rel, ext string, lines []string, project projectContext, seen map[string]bool, limit int) ([]ports.SASTRawFinding, scanStatus, error) {
	var hits []ports.SASTRawFinding
	var status scanStatus
	// The per-file budget is per CLASS. Sharing one counter let a file's style findings consume the whole
	// share before a security rule matched further down: one file on a real repository reached the cap at
	// exactly 50 findings, every one of them maintainability, so a weakness below that point would have been
	// dropped for want of budget spent on formatting. The tree-wide caps are unchanged, so the report does
	// not grow; only the order in which a single file may spend its share does.
	securityHits, qualityHits := 0, 0
	// add reports whether scanning this file should CONTINUE. A full quality bucket drops the finding and
	// keeps going, because the security rules below it must still get their chance; only a full security
	// bucket ends the file.
	add := func(h ports.SASTRawFinding) bool {
		if !a.lineInScope(h.File, h.Line) {
			// Outside the caller's scope: neither kept nor counted, so a backlog outside a change cannot
			// spend the budget the change's own findings need.
			return true
		}
		key := findingIdentity(h)
		if seen[key] {
			return true
		}
		if !isSecurityFinding(h) {
			if qualityHits >= limit {
				status.findingsTruncated = true
				status.droppedQuality++
				return true
			}
			qualityHits++
		} else {
			if securityHits >= limit {
				return false
			}
			securityHits++
		}
		seen[key] = true
		hits = append(hits, h)
		return true
	}
	var scalaLex scalaLexState
	var rubyLex rubyLexState
	var rubyERBLex rubyERBLexState
	var jsLex jsLexState
	var goExitFunc goExitFuncContext
	isJS := jsExts[ext]
	isGo := goExts[ext]
	// Browser context is a whole-file property, so it is decided once before the line loop.
	browserFile := isJS && (clientComponentExts[ext] || browserContextFile(lines)) || browserScriptHost(ext, lines)
	// So is "does this file handle requests at all": a file reader in a CLI is not a request sink,
	// whatever the variable is called.
	requestFile := requestContextFile(lines)
	jsServerFile := isJS && (project.jsServerFiles == nil || project.jsServerFiles[rel])
	isPHP := phpExts[ext]
	// A Python command call is judged with the lines its arguments continue on.
	isPython := pyExts[ext]
	// A Java query built only from literals and string constants needs the file's constants, which are
	// collected once, and only when a SQL concatenation rule matches.
	isJava := javaExts[ext]
	var javaConsts map[string]bool
	javaConstsReady := false
	// A translation catalogue is text for humans keyed by identifier, so a credential-shaped rule has
	// nothing to find there. Decided once per file rather than per line.
	localization := isLocalizationCatalogue(rel)
	var phpViews []phpLineView
	phpTextLines, phpCodeLines := lines, lines
	if isPHP {
		phpViews = phpLineViews(ext, rel, lines)
		phpTextLines, phpCodeLines = phpContextLines(ext, lines, phpViews)
	}
	var swift swiftSource
	if swiftExts[ext] {
		swift = a.swiftSource(lines)
	}
	var jsMemo jsLineMemo
	for i, text := range lines {
		if err := ctx.Err(); err != nil {
			return hits, status, err
		}
		line := i + 1
		matchText := text
		phpText := text
		isScala := scalaExts[ext]
		isRuby := rubyExts[ext]
		isVB := vbExts[ext]
		isSwift := swiftExts[ext]
		if isScala {
			matchText = scalaLex.codeOnly(text)
		} else if isRuby {
			if ext == ".erb" {
				matchText = rubyERBLex.codeOnly(text)
			} else {
				matchText = rubyLex.codeOnly(text)
			}
		} else if isVB {
			matchText = vbCodeOnly(text)
		} else if isJS {
			matchText = jsLex.codeOnly(text)
		} else if isPHP {
			phpText = phpViews[i].text
			matchText = phpViews[i].code
		}
		if len(text) > maxLineBytes {
			// Only a skipped line inside the scope can hide a finding the caller would keep.
			status.lineLimitReached = status.lineLimitReached || a.lineInScope(rel, line)
			continue // advance lexer state; callers mark the bounded scan incomplete
		}
		insideGoExitFunc := isGo && goExitFunc.advance(text)
		// Every gate in front of jsRuleMatches is fixed for the whole file, so a JavaScript line whose raw and
		// lexed text repeat an earlier line reaches the same rules with the same inputs. Reuse that answer.
		var jsLine jsLineResult
		if isJS && !a.noJSLineMemo {
			jsLine = jsMemo.begin(text, matchText)
		}
		var commandCall string
		commandCallReady := false
		for ri := range a.rules {
			if ri%64 == 0 {
				if err := ctx.Err(); err != nil {
					return hits, status, err
				}
			}
			r := &a.rules[ri]
			if !r.appliesTo(ext) {
				continue // language-gated rule on a non-matching file type
			}
			if localization && credentialShapedRuleIDs[r.id] {
				continue // a translation catalogue's values are UI text, never credentials
			}
			if r.id == "generic-sql-dynamic-execute" && pyExts[ext] && a.matchesRule("sqlalchemy-raw-sql-dynamic", ext, text) {
				continue // specialized SQLAlchemy rule owns this Python sink
			}
			if ktExts[ext] && kotlinRuleOwnsGeneric(r.id, a, ext, text) {
				continue
			}
			if r.id == "vb:empty-catch" || r.id == "vb:idisposable-not-disposed" {
				continue // bounded VB passes own these block-sensitive rules
			}
			if r.id == "go-log-fatal-in-code" && insideGoExitFunc {
				continue // main/init is exactly where ending the process is correct
			}
			if r.id == "ssrf-fetch-user-url" && (browserFile || project.jsBrowserFiles[rel]) {
				continue // a fetch in a DOM-touching file is a browser request, not server-side SSRF
			}
			if r.id == "generic-ssrf-request-url" && isJS && !jsServerFile {
				continue // a client http.get(BASE_URL) wrapper is not evidence of an inbound request
			}
			if requestSinkRules[r.id] && !requestFile {
				continue // no request reaches this file, so nothing in it reflects or traverses on request data
			}
			var matched bool
			// judgedCall is the joined command call the rule was judged on, when it is more than the line.
			judgedCall := ""
			if isScala && strings.HasPrefix(r.id, "scala:") {
				matched = scalaRuleMatches(r, text, matchText)
			} else if isRuby && strings.HasPrefix(r.id, "rb:") {
				matched = rubyRuleMatches(r, text, matchText)
			} else if isSwift && strings.HasPrefix(r.id, "swift-") {
				matched = swift.matches(r, i)
			} else if isVB && strings.HasPrefix(r.id, "vb:") {
				matched = vbRuleMatches(r, text, matchText)
			} else if isVB {
				matched = vbGenericRuleMatches(r, text, matchText)
			} else if isJS {
				if jsLine.replay {
					matched = jsLine.replayed(ri)
				} else if matched = jsRuleMatches(r, text, matchText); matched {
					jsLine.recordMatch(ri)
				}
			} else if isPHP && r.id == "php:closing-tag" {
				matched = phpClosingTagEligible(ext) && phpRuleMatches(r, phpText, matchText)
			} else if isPHP && phpRuleNeedsCodePosition(r.id) {
				matched = phpRuleMatches(r, phpText, matchText)
			} else if isPHP {
				matched = r.re.MatchString(phpText) && !r.skip(phpText)
			} else if isPython && pythonCommandCallRules[r.id] {
				// Black puts every argument of a long call on its own line, below the opening line.
				if !commandCallReady {
					commandCall, commandCallReady = pythonCommandCallText(lines, i), true
				}
				matched = r.re.MatchString(commandCall) && !r.skip(commandCall) &&
					(r.id != "generic-command-injection-sink" || !constantPythonCommand(commandCall))
				if commandCall != text {
					judgedCall = commandCall
				}
			} else {
				matched = r.re.MatchString(text) && !r.skip(text)
			}
			if !matched {
				if r.id == "generic-ssrf-request-url" && (isJS || dartExts[ext]) {
					matched = dynamicHTTPURLRe.MatchString(matchText) && !r.skip(matchText)
				}
			}
			if !matched {
				// The concatenation that makes this sink dangerous may sit on an earlier line.
				matched = crossLineMatch(r.id, ext, lines, i)
			}
			if matched && isJava && javaSQLConstantRules[r.id] {
				if !javaConstsReady {
					javaConsts, javaConstsReady = javaStringConstants(lines), true
				}
				if javaSQLSinkConstantOnly(lines, i, javaConsts) {
					continue // the query is built only from literals and compile-time string constants
				}
			}
			if matched && isPHP && phpRuleOwnsGeneric(r.id, a, ext, phpText, matchText) {
				continue
			}
			if matched && r.blockFn != nil && !r.blockFn(forwardBlock(lines, i)) {
				continue // the bounded block the match opens answers the question the line could not
			}
			if matched {
				h := ports.SASTRawFinding{
					File: rel, Line: line, RuleID: r.id, CWE: r.cwe,
					Severity: r.severity, Title: r.title, Description: r.desc,
					RuleType: string(r.ruleType()), RuleQuality: string(r.ruleQuality()),
				}
				contextLines := phpTextLines
				if judgedCall != "" {
					// The finding describes the call the rule judged, with the arguments of its later lines.
					contextLines = append([]string(nil), phpTextLines...)
					contextLines[i] = judgedCall
				}
				enrichAppSecContext(&h, contextLines, line, rel, project)
				if !add(h) {
					status.findingsTruncated = true
					status.stoppedEarly = true
					return hits, status, nil
				}
			}
		}
		jsMemo.finish(text, matchText, jsLine)
	}
	if phpExts[ext] {
		for start := range lines {
			if err := ctx.Err(); err != nil {
				return hits, status, err
			}
			text, code, ok, truncated := phpStatement(lines, phpViews, start)
			if truncated {
				status.statementLimitReached = true
			}
			if !ok {
				continue
			}
			for ri := range a.rules {
				r := &a.rules[ri]
				matchAt, matched := phpRuleMatchIndex(r, text, code)
				if !r.appliesTo(ext) || !matched || r.id == "php:closing-tag" && !phpClosingTagEligible(ext) || phpRuleOwnsGeneric(r.id, a, ext, text, code) {
					continue
				}
				if localization && credentialShapedRuleIDs[r.id] {
					continue // a translation catalogue's values are UI text, never credentials
				}
				line := start + 1 + strings.Count(text[:matchAt], "\n")
				h := ports.SASTRawFinding{
					File: rel, Line: line, RuleID: r.id, CWE: r.cwe,
					Severity: r.severity, Title: r.title, Description: r.desc,
					RuleType: string(r.ruleType()), RuleQuality: string(r.ruleQuality()),
				}
				enrichAppSecContext(&h, phpTextLines, line, rel, project)
				if !add(h) {
					status.findingsTruncated = true
					status.stoppedEarly = true
					return hits, status, nil
				}
			}
		}
	}
	contextual, err := a.contextualFindings(ctx, rel, ext, phpCodeLines, phpTextLines, project)
	if err != nil {
		return hits, status, err
	}
	for _, h := range contextual {
		if !add(h) {
			status.findingsTruncated = true
			status.stoppedEarly = true
			return hits, status, nil
		}
	}
	more, err := a.vbContextualFindings(ctx, rel, ext, lines, project, add)
	if err != nil {
		return hits, status, err
	}
	if !more {
		status.findingsTruncated = true
		status.stoppedEarly = true
	}
	return hits, status, nil
}

func (a *Analyzer) matchesRule(id, ext, text string) bool {
	r := a.byID[id]
	return r != nil && r.appliesTo(ext) && r.re.MatchString(text) && !r.skip(text)
}

var kotlinGenericOwners = map[string][]string{
	"generic-sql-dynamic-execute":    {"kotlin-sql-concat", "kotlin-sql-template"},
	"generic-command-injection-sink": {"kotlin-runtime-exec", "kotlin-process-builder-string"},
	"weak-hash-md5":                  {"kotlin-weak-hash"},
	"weak-hash-sha1":                 {"kotlin-weak-hash"},
	"weak-cipher":                    {"kotlin-weak-cipher"},
}

func kotlinRuleOwnsGeneric(generic string, a *Analyzer, ext, text string) bool {
	for _, owner := range kotlinGenericOwners[generic] {
		if a.matchesRule(owner, ext, text) {
			return true
		}
	}
	return false
}

var phpGenericOwners = map[string][]string{
	"generic-sql-dynamic-execute":          {"php:sql-concat", "php:sql-interpolation", "php:mysqli-query-request", "php:pdo-query-request"},
	"generic-command-injection-sink":       {"php:command-exec", "php:proc-open-string"},
	"unsafe-deserialization-generic":       {"php:unserialize-untrusted"},
	"dynamic-code-eval":                    {"php:eval-usage"},
	"weak-hash-md5":                        {"php:md5-usage", "php:weak-password-hash"},
	"weak-hash-sha1":                       {"php:sha1-usage", "php:weak-password-hash"},
	"weak-cipher":                          {"php:weak-cipher"},
	"generic-ssrf-request-url":             {"php:ssrf-file-get-contents", "php:curl-url-request"},
	"path-traversal-file-access":           {"php:file-read-request-path", "php:file-write-request-path"},
	"open-redirect-user-url":               {"php:open-redirect-request"},
	"insecure-tls-verify-disabled":         {"php:tls-peer-verification-off"},
	"insecure-randomness-security-context": {"php:insecure-random"},
}

func phpRuleOwnsGeneric(generic string, a *Analyzer, ext, raw, code string) bool {
	for _, owner := range phpGenericOwners[generic] {
		r := a.byID[owner]
		if r != nil && r.appliesTo(ext) && phpRuleMatches(r, raw, code) {
			return true
		}
	}
	return false
}

func (a *Analyzer) contextualFindings(ctx context.Context, rel, ext string, codeLines, contextLines []string, project projectContext) ([]ports.SASTRawFinding, error) {
	var hits []ports.SASTRawFinding
	for i := 0; i < len(codeLines); i++ {
		if err := ctx.Err(); err != nil {
			return hits, err
		}
		line := i + 1
		text := codeLines[i]
		if len(text) > maxLineBytes || commentOnlyLine(text) {
			continue
		}
		if !contextualStartLine(strings.ToLower(text)) {
			continue
		}
		codeBlock := boundedStatementBlock(codeLines, i, 18)
		contextBlock := boundedStatementBlock(contextLines, i, 18)
		lowerBlock := strings.ToLower(codeBlock)
		switch {
		case looksLikePrismaObjectByID(lowerBlock):
			if h, ok := a.findingFromRule(rel, ext, line, "possible-idor-prisma-id-only", contextLines, project); ok {
				calibrateContextBlockFinding(&h, contextBlock, line)
				hits = append(hits, h)
			}
		case looksLikeMassAssignment(lowerBlock):
			if h, ok := a.findingFromRule(rel, ext, line, "mass-assignment-request-body", contextLines, project); ok {
				calibrateContextBlockFinding(&h, contextBlock, line)
				hits = append(hits, h)
			}
		}
	}
	return dedupeFindings(hits), nil
}

func contextualStartLine(line string) bool {
	return strings.Contains(line, "prisma.") ||
		strings.Contains(line, ".create(") ||
		strings.Contains(line, ".update(") ||
		strings.Contains(line, "new ")
}

func calibrateContextBlockFinding(h *ports.SASTRawFinding, block string, line int) {
	source, sourceEvidence := sourceFromContextBlock(block, line)
	if source != "" {
		h.Source = source
		h.SourceEvidence = sourceEvidence
	}
	if h.Source == "unknown" {
		return
	}
	if h.DataFlowConfidence == "context-only" || h.DataFlowConfidence == "missing" {
		h.DataFlowEvidence = "variable-derived: request/source cue and sink fields appear in the same bounded statement block"
		h.DataFlowConfidence = "variable-derived"
		h.DataFlow = dataflowSummary(h.Source, h.Sink, h.Route)
	}
	ctx := ruleContext{
		RuleID:         h.RuleID,
		CWE:            h.CWE,
		Route:          h.Route,
		Source:         h.Source,
		Counter:        h.CounterEvidence,
		FlowConfidence: h.DataFlowConfidence,
		Rel:            h.File,
		Lines:          strings.Split(block, "\n"),
	}
	if reason := staticFalsePositiveReason(ctx); reason != "" {
		h.CounterEvidence = "static false-positive counter-pattern: " + reason
		ctx.Counter = h.CounterEvidence
	}
	h.ValidationRubric = validationRubric(h.Route, h.Source, h.Sink, h.AuthScope, h.Exposure, h.CounterEvidence, h.DataFlowConfidence)
	h.ValidationDisposition = validationDisposition(ctx)
	if h.ValidationDisposition == "false-positive-static" {
		h.Exploitability = "not exploitable in static triage: " + strings.TrimPrefix(h.CounterEvidence, "static false-positive counter-pattern: ")
		h.AttackPath = "No attack path: deterministic framework/context counter-pattern closes this as a static false positive."
		h.SeverityRationale = "Closed as a static false positive by deterministic counter-pattern evidence; do not promote unless a human reopens it with new evidence."
		h.Confidence = "low"
	} else {
		h.Exploitability = exploitabilitySummary(h.AuthScope, h.Route, h.Source, h.Sink, h.DataFlowConfidence)
		h.SeverityRationale = severityRationale(h.CWE, string(h.Severity), h.AuthScope, h.Source, h.Route, h.CounterEvidence, h.DataFlowConfidence)
		h.Confidence = confidenceSummary(h.Route, h.Source, h.Sink, h.AuthScope, h.CounterEvidence, h.DataFlowConfidence)
	}
}

func sourceFromContextBlock(block string, line int) (source, evidence string) {
	if label := phpSuperglobalSourceLabel(block); label != "" {
		return label, "bounded statement block near line " + strconv.Itoa(line) + ": " + label + " cue"
	}
	lower := strings.ToLower(block)
	switch {
	case strings.Contains(lower, "req.params") || strings.Contains(lower, "params[") || strings.Contains(lower, "c.param"):
		return "HTTP route parameter", "bounded statement block near line " + strconv.Itoa(line) + ": HTTP route parameter cue"
	case strings.Contains(lower, "req.query") || strings.Contains(lower, "request.args"):
		return "HTTP query parameter", "bounded statement block near line " + strconv.Itoa(line) + ": HTTP query parameter cue"
	case strings.Contains(lower, "req.body") || strings.Contains(lower, "request.body") || strings.Contains(lower, "request.data"):
		return "HTTP request body", "bounded statement block near line " + strconv.Itoa(line) + ": HTTP request body cue"
	default:
		return "", ""
	}
}

func (a *Analyzer) findingFromRule(rel, ext string, line int, ruleID string, lines []string, project projectContext) (ports.SASTRawFinding, bool) {
	for ri := range a.rules {
		r := &a.rules[ri]
		if r.id != ruleID {
			continue
		}
		if !r.appliesTo(ext) {
			return ports.SASTRawFinding{}, false // honor the language gate on the contextual path too
		}
		h := ports.SASTRawFinding{
			File: rel, Line: line, RuleID: r.id, CWE: r.cwe,
			Severity: r.severity, Title: r.title, Description: r.desc,
			RuleType: string(r.ruleType()), RuleQuality: string(r.ruleQuality()),
		}
		enrichAppSecContext(&h, lines, line, rel, project)
		return h, true
	}
	return ports.SASTRawFinding{}, false
}

func boundedStatementBlock(lines []string, start, maxLines int) string {
	end := min(len(lines), start+maxLines)
	var out []string
	depth := 0
	started := false
	for i := start; i < end; i++ {
		line := lines[i]
		out = append(out, line)
		for _, ch := range line {
			switch ch {
			case '(', '{', '[':
				depth++
				started = true
			case ')', '}', ']':
				if depth > 0 {
					depth--
				}
			}
		}
		trimmed := strings.TrimSpace(line)
		if started && depth == 0 && (strings.HasSuffix(trimmed, ")") || strings.HasSuffix(trimmed, ");") || strings.HasSuffix(trimmed, "})")) {
			break
		}
	}
	return strings.Join(out, "\n")
}

func looksLikePrismaObjectByID(block string) bool {
	if !(strings.Contains(block, "prisma.") &&
		(strings.Contains(block, ".findunique(") || strings.Contains(block, ".update(") || strings.Contains(block, ".delete("))) {
		return false
	}
	if !strings.Contains(block, "where") || !strings.Contains(block, "id") {
		return false
	}
	return strings.Contains(block, "req.params") || strings.Contains(block, "req.query") ||
		strings.Contains(block, "request.args") || strings.Contains(block, "params[") ||
		strings.Contains(block, "c.param") || strings.Contains(block, "formvalue")
}

func looksLikeMassAssignment(block string) bool {
	if !(strings.Contains(block, ".create(") || strings.Contains(block, ".update(") || strings.Contains(block, "new ")) {
		return false
	}
	if !(strings.Contains(block, "data") || strings.Contains(block, "attributes") || strings.Contains(block, "create")) {
		return false
	}
	return strings.Contains(block, "req.body") || strings.Contains(block, "request.body") ||
		strings.Contains(block, "request.data") || strings.Contains(block, "$_post") ||
		strings.Contains(block, "params")
}

func findingIdentity(h ports.SASTRawFinding) string {
	return h.File + "\x00" + strconv.Itoa(h.Line) + "\x00" + h.RuleID + "\x00" + h.CWE + "\x00" + h.Route + "\x00" + h.Sink
}

func dedupeFindings(in []ports.SASTRawFinding) []ports.SASTRawFinding {
	seen := map[string]bool{}
	out := make([]ports.SASTRawFinding, 0, len(in))
	for _, h := range in {
		key := findingIdentity(h)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}

// isSecurityFinding reports whether a raw hit is a security weakness rather than a maintainability or
// reliability smell, so the report budget can be spent on security first. RuleType carries the rule's own
// classification and an empty value means a security vulnerability, which is the documented default in
// ports.SASTRawFinding. A security_hotspot counts: it is a control worth a human look, not a style note.
func isSecurityFinding(f ports.SASTRawFinding) bool {
	switch f.RuleType {
	case "", "vulnerability", "security_hotspot":
		return true
	}
	return f.RuleQuality == "security"
}

// forwardBlockLines caps how far a blockFn rule reads past its match. A struct or options literal that
// runs longer than this is not the shape these rules are written for, and an unbounded read would let one
// pathological file dominate the scan.
const forwardBlockLines = 24

// forwardBlock returns the brace-balanced text a match at index at opens, bounded by forwardBlockLines. It
// stops as soon as the braces opened on the first line are closed, so an adjacent literal further down the
// file cannot answer for this one. When the braces never balance within the cap the whole window is
// returned, which keeps the rule fail-open (it reports) rather than silently clearing a real finding.
func forwardBlock(lines []string, at int) string {
	if at < 0 || at >= len(lines) {
		return ""
	}
	var b strings.Builder
	depth := 0
	started := false
	for i := at; i < len(lines) && i < at+forwardBlockLines; i++ {
		b.WriteString(lines[i])
		b.WriteByte('\n')
		for _, c := range lines[i] {
			switch c {
			case '{', '(':
				depth++
				started = true
			case '}', ')':
				if depth > 0 {
					depth--
				}
			}
		}
		if started && depth == 0 {
			break
		}
	}
	return b.String()
}
