// Package codequality assembles the code-quality findings for a source tree: it runs the deterministic
// maintainability/reliability rule engine and layers on the metric-derived signals (duplication, and
// complexity when an AST backend is available), mapping everything to first-party finding.Finding values
// (Kind=quality/reliability, ungated, publishable like SAST). No LLM, no persistence – a read-only
// producer the CLI (and, later, the scan pipeline + UI) consume.
package codequality

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// DefaultComplexityThreshold is the cyclomatic complexity above which a function earns a maintainability
// finding (a widely used "refactor" line). Configurable via WithComplexityThreshold.
const DefaultComplexityThreshold = 15

// Service produces code-quality findings. analyzer is required; dup, metrics and inventory are optional
// enrichers.
type Service struct {
	analyzer               ports.CodeAnalyzer
	dup                    ports.DuplicationScanner
	metrics                ports.CodeMetricsProvider
	inventory              ports.CodeInventoryScanner
	bugs                   ports.BugDetector
	structural             ports.CodeAnalyzer
	coupling               ports.CouplingAnalyzer
	history                ports.GitHistoryCollector
	historyDepth           int
	defaultHeadCommit      string
	behavioralUnavailable  string
	astUnavailable         string
	complexityMin          int
	emitComplexityFindings bool
	includeTestSmells      bool
}

// Option configures a Service.
type Option func(*Service)

// WithDuplication adds duplicated-block maintainability findings.
func WithDuplication(d ports.DuplicationScanner) Option { return func(s *Service) { s.dup = d } }

// WithInventory wires the code-size inventory, enabling Report() to compute ratings + a health summary.
func WithInventory(inv ports.CodeInventoryScanner) Option {
	return func(s *Service) { s.inventory = inv }
}

// WithBugs wires the deeper AST bug detector (unreachable code, constant conditions), emitting its
// findings as Kind=reliability. Requires the synapse-ast sidecar; degrades to nothing without it.
func WithBugs(b ports.BugDetector) Option { return func(s *Service) { s.bugs = b } }

// WithStructuralAnalyzer adds language-aware AST findings. It is optional; an unavailable sidecar returns
// no findings through its adapter.
func WithStructuralAnalyzer(a ports.CodeAnalyzer) Option {
	return func(s *Service) { s.structural = a }
}

// WithCoupling adds deterministic first-party module dependency measures to
// full reports. It does not create findings or change the default quality gate.
func WithCoupling(analyzer ports.CouplingAnalyzer) Option {
	return func(s *Service) { s.coupling = analyzer }
}

// WithGitHistory adds bounded git history evidence to compute behavioral hotspots on full reports.
func WithGitHistory(collector ports.GitHistoryCollector, depth int, head ...string) Option {
	return func(s *Service) {
		s.history = collector
		s.historyDepth = depth
		if len(head) > 0 {
			s.defaultHeadCommit = head[0]
		}
	}
}

// WithBehavioralHotspotsUnavailable records why behavioral hotspots cannot be collected in this
// deployment. It is intended for deliberately disabled infrastructure, so new analyses remain
// distinguishable from legacy analyses that predate behavioral hotspot snapshots.
func WithBehavioralHotspotsUnavailable(reason string) Option {
	return func(s *Service) { s.behavioralUnavailable = strings.TrimSpace(reason) }
}

// WithASTChecksUnavailable records why the structural and bug checks cannot run in this deployment,
// for example because no confined tool runner is configured. Grades that depend on them are then
// qualified as unavailable with reason, rather than as checks nobody asked for.
func WithASTChecksUnavailable(reason string) Option {
	return func(s *Service) { s.astUnavailable = strings.TrimSpace(reason) }
}

// WithComplexityMetricsOnly adds complexity measurement to reports without emitting maintainability findings
// or changing quality gates.
func WithComplexityMetricsOnly(m ports.CodeMetricsProvider) Option {
	return func(s *Service) {
		s.metrics = m
		s.emitComplexityFindings = false
	}
}

// bugCWE maps a deeper-bug rule id to its CWE for the finding.
var bugCWE = map[string]string{
	"reliability-unreachable-code":   "CWE-561", // dead code
	"reliability-constant-condition": "CWE-570", // expression is always false/true
}

// WithTestScopedSmells controls whether info-severity code smells located in test code (src/test,
// *_test.*, *.spec.*, __tests__, testdata, ...) are emitted. They are SUPPRESSED by default: a rule like
// commented-out-code fires heavily in tests and otherwise drowns the higher-value findings (complexity,
// duplication, reliability). Pass true to restore full verbosity. Only Info-severity smells are affected;
// medium/high findings (and every non-test finding) are always kept.
//
// Because the filter lives in the single analyze() chokepoint, it also applies to BuildReport and thus to
// rating.Compute: test-scoped Info smells (5 debt-minutes each) are excluded from the technical-debt total
// and the maintainability grade by default, which is intentional (test TODOs are not production debt).
func WithTestScopedSmells(include bool) Option {
	return func(s *Service) { s.includeTestSmells = include }
}

// WithComplexity adds high-complexity maintainability findings (functions over threshold), using the AST
// metrics provider. threshold <= 0 uses DefaultComplexityThreshold.
func WithComplexity(m ports.CodeMetricsProvider, threshold int) Option {
	return func(s *Service) {
		s.metrics = m
		s.emitComplexityFindings = true
		if threshold > 0 {
			s.complexityMin = threshold
		}
	}
}

// New returns a Service. analyzer is required.
func New(analyzer ports.CodeAnalyzer, opts ...Option) *Service {
	s := &Service{analyzer: analyzer, complexityMin: DefaultComplexityThreshold}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Analyze returns the code-quality findings for root, sorted deterministically by dedup key.
func (s *Service) Analyze(ctx context.Context, root string) ([]finding.Finding, error) {
	findings, _, _, _, err := s.analyze(ctx, root)
	return findings, err
}

// ASTOutcome records a requested analysis independently of its finding count.
type ASTOutcome struct {
	Dimension string `json:"dimension"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

type analysisGaps struct {
	truncated  bool
	unreadable ports.UnreadablePaths
	ast        []ASTOutcome
	astErr     error
}

// Keep provider diagnostics out of user-facing errors without losing errors.Is.
type astFailure struct {
	dimension string
	cause     error
}

func (e astFailure) Error() string { return e.dimension + " analysis failed" }
func (e astFailure) Unwrap() error { return e.cause }

// OnlyCheckFailures reports whether err carries nothing but failed structural, complexity or bug
// checks. BuildReport returns such an error alongside a report whose other findings, coverage and
// qualified grades are still valid, so a caller can keep that report and record the checks as failed.
// Any other error, including a cancellation, returns false.
func OnlyCheckFailures(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		if len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			if !OnlyCheckFailures(part) {
				return false
			}
		}
		return true
	}
	_, ok := err.(astFailure)
	return ok
}

func (g *analysisGaps) recordAST(dimension string, available bool, err error) bool {
	outcome := ASTOutcome{Dimension: dimension, Status: "completed"}
	switch {
	case err != nil:
		outcome.Status, outcome.Reason = "failed", "analysis_failed"
		g.astErr = errors.Join(g.astErr, astFailure{dimension, err})
	case !available:
		outcome.Status, outcome.Reason = "unavailable", "backend_unavailable"
	}
	g.ast = append(g.ast, outcome)
	return err == nil && available
}

// analyze runs the rule engine + the metric bridges once, returning the findings, reports, and what the code
// analyzers did not cover. A nil pointer means the respective metric analyzer did not run.
func (s *Service) analyze(ctx context.Context, root string) ([]finding.Finding, *measure.DuplicationReport, *measure.ComplexityReport, analysisGaps, error) {
	var out []finding.Finding
	var dupReport *measure.DuplicationReport
	var compReport *measure.ComplexityReport

	if err := ctx.Err(); err != nil {
		return nil, nil, nil, analysisGaps{}, err
	}
	analysis, err := s.analyzer.Analyze(ctx, root)
	if err != nil {
		return nil, nil, nil, analysisGaps{}, fmt.Errorf("code analysis: %w", err)
	}
	gaps := analysisGaps{truncated: analysis.Truncated, unreadable: analysis.Unreadable}
	appendRaws := func(raws []ports.CodeAnalysisRawFinding) {
		for _, r := range raws {
			if !s.includeTestSmells && r.Severity == shared.SeverityInfo && isTestPath(r.File) {
				continue // low-value info smell in test code – suppressed by default (see WithTestScopedSmells)
			}
			out = append(out, newRawFinding(r))
		}
	}
	appendRaws(analysis.Findings)
	if s.structural != nil {
		structural, serr := s.structural.Analyze(ctx, root)
		if ctx.Err() != nil {
			return nil, nil, nil, analysisGaps{}, ctx.Err()
		}
		if gaps.recordAST("structural", !structural.Unavailable, serr) {
			gaps.truncated = gaps.truncated || structural.Truncated
			appendRaws(structural.Findings)
		}
	}

	if s.dup != nil {
		rep, derr := s.dup.Duplication(ctx, root)
		if derr != nil {
			return nil, nil, nil, analysisGaps{}, fmt.Errorf("duplication: %w", derr)
		}
		dupReport = &rep
		for _, b := range rep.Blocks {
			if len(b.Occurrences) == 0 {
				continue
			}
			o := b.Occurrences[0] // anchor the finding at the first occurrence
			title := fmt.Sprintf("Duplicated block (%d tokens, %d places)", b.Tokens, len(b.Occurrences))
			desc := "This block is duplicated elsewhere; extract it into a shared function/module to avoid divergent edits."
			out = append(out, newFinding("quality", "quality-duplicated-block", "CWE-1041", shared.SeverityLow, title, desc, o.File, o.StartLine))
		}
	}

	if s.metrics != nil {
		rep, available, merr := s.metrics.Complexity(ctx, root)
		if ctx.Err() != nil {
			return nil, nil, nil, analysisGaps{}, ctx.Err()
		}
		if gaps.recordAST("complexity", available, merr) {
			compReport = &rep
			gaps.truncated = gaps.truncated || rep.Truncated
			if s.emitComplexityFindings {
				for _, f := range rep.Functions {
					if f.Language == "Kotlin" || f.Language == "PHP" {
						if f.Cognitive > s.complexityMin {
							ruleID := "kotlin-cognitive-complexity"
							if f.Language == "PHP" {
								ruleID = "php:cognitive-complexity"
							}
							title := fmt.Sprintf("High cognitive complexity: %d (%s)", f.Cognitive, f.Name)
							desc := fmt.Sprintf("%s function %q has cognitive complexity %d, above %d. Use guard clauses or extract focused functions.", f.Language, f.Name, f.Cognitive, s.complexityMin)
							out = append(out, newFinding("quality", ruleID, "CWE-1120", shared.SeverityMedium, title, desc, f.File, f.Line))
						}
						continue
					}
					if f.Cyclomatic > s.complexityMin {
						title := fmt.Sprintf("High cyclomatic complexity: %d (%s)", f.Cyclomatic, f.Name)
						desc := fmt.Sprintf("Function %q has cyclomatic complexity %d (cognitive %d), above %d. Break it into smaller units to improve testability and readability.", f.Name, f.Cyclomatic, f.Cognitive, s.complexityMin)
						out = append(out, newFinding("quality", "quality-high-complexity", "CWE-1120", shared.SeverityMedium, title, desc, f.File, f.Line))
					}
				}
				for _, f := range rep.OverCognitive(s.complexityMin) {
					if f.Language != "Swift" {
						continue
					}
					title := fmt.Sprintf("High cognitive complexity: %d (%s)", f.Cognitive, f.Name)
					desc := fmt.Sprintf("Swift function %q has cognitive complexity %d, above %d. Break nested decisions into smaller units or use guard clauses.", f.Name, f.Cognitive, s.complexityMin)
					out = append(out, newFinding("quality", "swift:cognitive-complexity", "", shared.SeverityMedium, title, desc, f.File, f.Line))
				}
			}
		}
	}

	if s.bugs != nil {
		bugs, available, berr := s.bugs.Bugs(ctx, root)
		if ctx.Err() != nil {
			return nil, nil, nil, analysisGaps{}, ctx.Err()
		}
		if gaps.recordAST("bugs", available, berr) {
			gaps.truncated = gaps.truncated || bugs.Truncated
			for _, b := range bugs.Findings {
				out = append(out, newFinding("reliability", b.Rule, bugCWE[b.Rule], shared.SeverityMedium, b.Message, b.Message, b.File, b.Line))
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].DedupKey < out[j].DedupKey })
	return out, dupReport, compReport, gaps, gaps.astErr
}

// analyzerKinds maps the kind vocabulary the deterministic analyzers emit onto the three domain kinds
// this producer publishes. The mapping is many-to-one on purpose: the AST sidecar's language packs speak
// their own vocabulary ("security" for the HTML security rules, "maintainability" for the CSS rules)
// while the pure-Go rule engine speaks the domain one. Extending a language pack must not require a
// change here, so domainKind falls back instead of failing.
var analyzerKinds = map[string]finding.Kind{
	"quality":         finding.KindQuality,
	"maintainability": finding.KindQuality,
	"reliability":     finding.KindReliability,
	"sast":            finding.KindSAST,
	"security":        finding.KindSAST,
}

// domainKind resolves the kind an analyzer reported to a domain finding kind. An unrecognized kind is a
// maintainability signal, never an error: a rule added to a language pack must not be able to fail a
// whole run (that was the "unknown code-analysis finding kind" crash on any tree containing HTML or CSS).
func domainKind(raw string) finding.Kind {
	if k, ok := analyzerKinds[strings.ToLower(strings.TrimSpace(raw))]; ok {
		return k
	}
	return finding.KindQuality
}

// newFinding maps a raw code-quality signal to a first-party finding. The DedupKey
// (cq:<kind>:<rule>:<file>:<line>) keeps this producer separate from pattern-SAST while preserving the
// SARIF exporter physical location. The kind in the key is the RESOLVED domain kind, so the key vocabulary
// stays the three domain kinds whatever an analyzer calls its rule class. The finding is TRANSIENT
// (read-only CLI/SARIF producer): EngagementID and Audit are intentionally unset; SCA scan wiring
// populates them before persistence.
func newFinding(kind, ruleID, cwe string, sev shared.Severity, title, desc, file string, line int) finding.Finding {
	k := domainKind(kind)
	dedup := "cq:" + string(k) + ":" + ruleID + ":" + file + ":" + strconv.Itoa(line)
	return finding.Finding{
		ID:             deterministicID(dedup),
		Title:          fmt.Sprintf("%s (%s:%d)", title, file, line),
		Description:    desc,
		Severity:       sev,
		CWE:            cwe,
		Sources:        []string{"synapse-codeanalysis"},
		Class:          finding.ClassFirstParty,
		Status:         finding.StatusOpen,
		Kind:           k,
		RuleKey:        ruleID,
		DedupKey:       dedup,
		SourceLocation: &finding.SourceLocation{File: file, StartLine: line, EndLine: line},
	}
}

// newRawFinding is newFinding for analyzer output, keeping the analyzer's exact source range when it
// reports one. The identity still uses the start line only, so a range never changes a finding's ID or
// DedupKey; a range that does not validate leaves the line-only location in place.
func newRawFinding(r ports.CodeAnalysisRawFinding) finding.Finding {
	f := newFinding(r.Kind, r.RuleID, r.CWE, r.Severity, r.Title, r.Description, r.File, r.Line)
	if r.StartColumn == nil || r.EndColumn == nil {
		return f
	}
	startColumn, endColumn := *r.StartColumn, *r.EndColumn
	ranged := finding.SourceLocation{File: r.File, StartLine: r.Line, EndLine: r.EndLine, StartColumn: &startColumn, EndColumn: &endColumn}
	if ranged.Validate() == nil {
		f.SourceLocation = &ranged
	}
	return f
}

func deterministicID(dedupKey string) shared.ID {
	sum := sha256.Sum256([]byte("codequality|" + dedupKey))
	return shared.ID(hex.EncodeToString(sum[:16]))
}

// isTestPath reports whether a source path is test/spec/fixture code, where info-severity smells
// (commented-out code, TODOs) are low-value noise. Matches common directory and filename conventions
// across ecosystems (Go _test.go, JS/TS .test./.spec., Python test_*, Java src/test + *Test.java, ...).
func isTestPath(p string) bool {
	slash := filepath.ToSlash(p)
	q := strings.ToLower(slash)
	// Directory conventions. Deliberately NOT /testing/ or /spec(s)/ – those are common production
	// package/dir names (test helpers that ship in the binary, OpenAPI/language specs).
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/__mocks__/", "/testdata/", "/fixtures/"} {
		if strings.Contains(q, seg) {
			return true
		}
	}
	if strings.HasPrefix(q, "test/") || strings.HasPrefix(q, "tests/") || strings.HasPrefix(q, "testdata/") {
		return true
	}
	base := q
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if strings.HasPrefix(base, "test_") { // python test_foo.py
		return true
	}
	// Dot/underscore-bounded filename conventions (JS/TS .test./.spec., Python _test./_spec.).
	for _, m := range []string{"_test.", ".test.", "_spec.", ".spec."} {
		if strings.Contains(base, m) {
			return true
		}
	}
	// CamelCase suffix conventions (JUnit/Kotlin/C#/Scala). Matched case-sensitively on the ORIGINAL
	// basename so a capital T distinguishes FooTest.java from production files like Latest.java/Contest.java.
	obase := filepath.Base(slash)
	for _, suf := range []string{"Test.java", "Tests.java", "Test.kt", "Tests.kt", "Test.cs", "Tests.cs", "Test.vb", "Tests.vb", "Spec.scala"} {
		if strings.HasSuffix(obase, suf) {
			return true
		}
	}
	baseNoExt := strings.TrimSuffix(obase, filepath.Ext(obase))
	if strings.EqualFold(filepath.Ext(obase), ".vb") && (strings.HasSuffix(baseNoExt, "Test") || strings.HasSuffix(baseNoExt, "Tests")) {
		return true
	}
	return false
}

// Report is the full code-quality dashboard payload for a source tree: the per-language inventory, the
// findings, the duplication summary, and the rolled-up A-E health ratings + technical debt.
type Report struct {
	ASTCoverage        []ASTOutcome                      `json:"ast_coverage,omitempty"`
	Inventory          measure.Inventory                 `json:"inventory"`
	Findings           []finding.Finding                 `json:"findings"`
	Duplication        *measure.DuplicationReport        `json:"duplication,omitempty"`
	Complexity         *measure.ComplexityReport         `json:"complexity,omitempty"`
	Coupling           *measure.CouplingReport           `json:"coupling,omitempty"`
	BehavioralHotspots *measure.BehavioralHotspotsReport `json:"behavioral_hotspots,omitempty"`
	// Truncated reports that the findings are a lower bound: a cap stopped an analyzer, or Unreadable names
	// paths the rule engine could not read.
	Truncated bool `json:"truncated,omitempty"`
	// Unreadable names the directories and files below the root the rule engine would have analyzed and
	// could not read, relative to the root and bounded (ports.MaxUnreadablePaths), with the total.
	Unreadable ports.UnreadablePaths `json:"unreadable,omitzero"`
	Rating     rating.Report         `json:"rating"`
}

// BuildReport computes the full dashboard report for root. Findings come from Analyze (which already
// bridges duplication + complexity); the inventory + duplication summary + ratings are added for display.
// A failed AST dimension returns its error alongside the independent findings and coverage.
func (s *Service) BuildReport(ctx context.Context, root string) (Report, error) {
	return s.buildReport(ctx, root, s.defaultHeadCommit)
}

// BuildReportForCommit builds a report pinned to the immutable commit captured by the acquired
// workspace. Keeping the commit on the call rather than the shared Service prevents concurrent scans
// from ever collecting history for one workspace while labelling it as another.
func (s *Service) BuildReportForCommit(ctx context.Context, root, headCommit string) (Report, error) {
	return s.buildReport(ctx, root, headCommit)
}

func (s *Service) buildReport(ctx context.Context, root, headCommit string) (Report, error) {
	findings, dup, comp, gaps, err := s.analyze(ctx, root) // reuse the duplication report Analyze already computed
	if err != nil && gaps.astErr == nil {
		return Report{}, err
	}
	rep := Report{
		Findings: findings, Duplication: dup, Complexity: comp, ASTCoverage: gaps.ast,
		Truncated: gaps.truncated || gaps.unreadable.Total > 0, Unreadable: gaps.unreadable,
	}
	if s.inventory != nil {
		inv, ierr := s.inventory.Inventory(ctx, root)
		if ierr != nil {
			return Report{}, fmt.Errorf("inventory: %w", ierr)
		}
		rep.Inventory = inv
	}
	if s.coupling != nil {
		coupling, couplingErr := s.coupling.AnalyzeCoupling(ctx, root)
		if couplingErr != nil {
			return Report{}, fmt.Errorf("coupling: %w", couplingErr)
		}
		rep.Coupling = &coupling
	}
	if s.history != nil {
		hist, herr := s.history.CollectHistory(ctx, root, headCommit, s.historyDepth)
		if herr != nil {
			if ctx.Err() != nil {
				return Report{}, ctx.Err()
			}
			hist = ports.GitHistoryResult{
				Requested: max(s.historyDepth-1, 0),
				Available: false,
				Reason:    "history_collection_failed",
			}
		}
		hotspots, berr := measure.BuildBehavioralHotspots(measure.BuildBehavioralHotspotsInput{
			Inventory:        rep.Inventory,
			Complexity:       comp,
			Commits:          hist.Commits,
			HeadCommit:       hist.HeadCommit,
			RequestedCommits: hist.Requested,
			EvaluatedCommits: hist.Evaluated,
			ReachedRoot:      hist.ReachedRoot,
			HistoryAvailable: hist.Available,
			HistoryReason:    hist.Reason,
		})
		if berr != nil {
			return Report{}, fmt.Errorf("behavioral hotspots: %w", berr)
		}
		rep.BehavioralHotspots = &hotspots
	} else if s.behavioralUnavailable != "" {
		hotspots := measure.BehavioralHotspotsReport{
			Version:      measure.BehavioralHotspotsSchemaVersion,
			Availability: measure.BehavioralUnavailable,
			Reason:       s.behavioralUnavailable,
		}
		if validateErr := hotspots.Validate(); validateErr != nil {
			return Report{}, fmt.Errorf("behavioral hotspots unavailable snapshot: %w", validateErr)
		}
		rep.BehavioralHotspots = &hotspots
	}
	rep.Rating = rating.Qualify(rating.Compute(findings, rep.Inventory.Totals().CodeLines), s.checkOutcomes(gaps.ast))
	return rep, err
}

// checkOutcomes reports what happened to every check a grade can require. A check the service was
// built without is unavailable when the deployment said why, and not requested otherwise.
func (s *Service) checkOutcomes(ast []ASTOutcome) []rating.CheckOutcome {
	recorded := make(map[string]ASTOutcome, len(ast))
	for _, o := range ast {
		recorded[o.Dimension] = o
	}
	absent := func(check string) rating.CheckOutcome {
		if s.astUnavailable != "" {
			return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: s.astUnavailable}
		}
		return rating.CheckOutcome{Check: check, Status: rating.CheckNotRequested}
	}
	out := make([]rating.CheckOutcome, 0, 3)
	if s.dup != nil {
		out = append(out, rating.CheckOutcome{Check: "duplication", Status: rating.CheckCompleted})
	} else {
		out = append(out, rating.CheckOutcome{Check: "duplication", Status: rating.CheckNotRequested})
	}
	for _, check := range []string{"structural", "bugs"} {
		o, ok := recorded[check]
		if !ok {
			out = append(out, absent(check))
			continue
		}
		out = append(out, rating.CheckOutcome{Check: check, Status: rating.CheckStatus(o.Status), Reason: o.Reason})
	}
	return out
}
