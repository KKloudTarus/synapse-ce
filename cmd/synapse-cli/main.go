// Command synapse-cli runs Synapse's own SCA pipeline from the command line.
// Its primary use is dogfooding: scan Synapse's own dependencies in CI
// and fail the build on findings at or above a severity threshold.
//
// It runs the SAME engagement-gated Scan path the API uses: an ephemeral
// in-memory engagement covering the target path is created so scope enforcement
// is exercised, not bypassed. Nothing is persisted.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/modfile"

	"github.com/KKloudTarus/synapse-ce/internal/composition/exportcompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/suppression"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/llm/openai"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/secretverify"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourcesnippet"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/bincat"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeinventory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/coupling"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/coverage"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/doctor"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/duplication"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/enry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitdiff"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/githistory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gomodgraph"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gradleresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ignorefile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarchecksum"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarhash"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarlicense"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jvmreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensefile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensemeta"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/manifest"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/manifestresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/mavencoord"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/mavenresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/msi"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/npmresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/nvd"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ospkg"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/qualityprofile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/risk"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/secretscan"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/syft"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/vexfile"
	"github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/advisoryingest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fptriage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/slauc"
	"gopkg.in/yaml.v3"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	// --help anywhere prints the usage and exits 0. Without this, `synapse-cli scan --help` took --help as
	// the path to scan and failed with a confusing lstat error, and there was no way to ask the binary what
	// flags it supports. The bare help command is only special in command position.
	for i, arg := range os.Args[1:] {
		if arg == "--help" || arg == "-h" || (i == 0 && arg == "help") {
			usageTo(os.Stdout)
			os.Exit(0)
		}
	}
	switch os.Args[1] {
	case "doctor":
		if err := runDoctor(os.Args[2:]); err != nil {
			fail(err)
		}
	case "scan":
		runScan()
	case "publish-source":
		if err := runPublishSource(os.Args[2:]); err != nil {
			fail(err)
		}
	// validate-sarif is named for what it does: it reports what the server would accept or refuse and
	// writes nothing. `import-sarif` is kept as an alias so an existing invocation still works, but it
	// prints the same "persisted: false" contract rather than implying an ingest happened.
	case "validate-sarif", "import-sarif":
		if err := validateSARIF(os.Args[2:]); err != nil {
			fail(err)
		}
	case "sync-advisories":
		if len(os.Args) < 3 {
			usage() // missing <dir> exits 2, consistent with scan's missing-path
		}
		if err := syncAdvisories(os.Args[2:]); err != nil {
			fail(err)
		}
	case "build-cvss-db":
		if len(os.Args) < 4 {
			usage() // need <out> + at least one NVD json input
		}
		if err := runBuildCVSSDB(os.Args[2], os.Args[3:]); err != nil {
			fail(err)
		}
	case "inventory":
		if len(os.Args) < 3 {
			usage() // missing <dir> exits 2
		}
		if err := runInventory(os.Args[2]); err != nil {
			fail(err)
		}
	case "metrics":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runMetrics(os.Args[2:]); err != nil {
			fail(err)
		}
	case "duplication":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runDuplication(os.Args[2:]); err != nil {
			fail(err)
		}
	case "quality":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runQuality(os.Args[2:]); err != nil {
			fail(err)
		}
	case "rating":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runRating(os.Args[2:]); err != nil {
			fail(err)
		}
	case "gate":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runGate(os.Args[2:]); err != nil {
			fail(err)
		}
	case "rulepack":
		if err := runRulePack(os.Args[2:]); err != nil {
			fail(err)
		}
	case "coverage":
		if len(os.Args) < 3 {
			usage()
		}
		if err := runCoverage(os.Args[2:]); err != nil {
			fail(err)
		}
	default:
		usage()
	}
}

// runDoctor prints an offline pre-scan readiness report. It never runs a scan, installs tools, or uses
// the network; tool probes are limited to PATH lookups and cheap version commands.
func runDoctor(args []string) error {
	dir := "."
	pathSet := false
	jsonOut := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonOut = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return usageFailed("unknown doctor option %q", args[i])
			}
			if pathSet {
				return usageFailed("doctor accepts at most one path")
			}
			dir = args[i]
			pathSet = true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := doctor.Probe(ctx, dir, doctor.Options{})
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printDoctorReport(rep)
	return nil
}

func printDoctorReport(rep doctor.Report) {
	fmt.Printf("\nSynapse doctor - %s\n", printable(rep.Target))
	fmt.Println("  tools:")
	for _, t := range rep.Tools {
		state := "missing"
		if t.Found {
			state = "found"
		}
		version := ""
		if t.Version != "" {
			version = " (" + printable(t.Version) + ")"
		}
		where := printable(t.Detail)
		if t.Path != "" {
			where = printable(t.Path)
			if t.Detail != "" {
				where += " - " + printable(t.Detail)
			}
		}
		if where != "" {
			fmt.Printf("    %-12s %-7s %s%s\n", printable(t.Name), state, where, version)
		} else {
			fmt.Printf("    %-12s %-7s%s\n", printable(t.Name), state, version)
		}
	}
	fmt.Println("  inventory:")
	if len(rep.Inventory.Markers) == 0 {
		fmt.Println("    no supported dependency markers found")
	} else {
		limit := len(rep.Inventory.Markers)
		if limit > 12 {
			limit = 12
		}
		for _, m := range rep.Inventory.Markers[:limit] {
			fmt.Printf("    %-18s %-9s %-10s %s\n", printable(m.Name), printable(m.Kind), printable(m.Ecosystem), printable(m.Path))
		}
		if extra := len(rep.Inventory.Markers) - limit; extra > 0 {
			fmt.Printf("    ... %d more marker(s)\n", extra)
		}
	}
	if len(rep.Inventory.Languages) > 0 {
		fmt.Print("    languages:")
		for _, l := range rep.Inventory.Languages {
			fmt.Printf(" %s=%d", printable(l.Name), l.Files)
		}
		fmt.Println()
	}
	if rep.Inventory.Truncated {
		fmt.Println("    inventory truncated at the traversal limit")
	}
	if total := rep.Inventory.UnreadableTotal; total > 0 {
		suffix := "s"
		if total == 1 {
			suffix = ""
		}
		fmt.Printf("    %d unreadable path%s:", total, suffix)
		for _, p := range rep.Inventory.Unreadable {
			fmt.Printf(" %s", printable(p))
		}
		if more := total - len(rep.Inventory.Unreadable); more > 0 {
			fmt.Printf(" ... %d more", more)
		}
		fmt.Println()
	}
	fmt.Println("  readiness:")
	for _, d := range rep.Dimensions {
		fmt.Printf("    %-13s %-11s %s\n", printable(d.Dimension), d.Status, printable(d.Reason))
		if d.NextStep != "" {
			fmt.Printf("                  next: %s\n", printable(d.NextStep))
		}
	}
}

// printable drops the characters with which text from outside could start a new line or change how one looks.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
}

// runInventory prints a per-language code-size inventory for a local source tree (the Phase-0
// code-quality surface). Pure-Go, read-only; no engagement/DB needed.
// runBuildCVSSDB parses NVD JSON feed files into a compact local CVSS database (JSONL, gzip if the
// out path ends .gz) that the offline severity enricher (SYNAPSE_NVD_CVSS_DB) reads to backfill CVSS
// with no network and no rate limit. Inputs may be plain or .gz NVD JSON (API 2.0 or legacy 1.1) and
// may be shell globs.
func runBuildCVSSDB(out string, inputs []string) error {
	var paths []string
	for _, in := range inputs {
		if matches, gerr := filepath.Glob(in); gerr == nil && len(matches) > 0 {
			paths = append(paths, matches...)
		} else {
			paths = append(paths, in)
		}
	}
	if len(paths) == 0 {
		return fmt.Errorf("no NVD json inputs")
	}
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("create %s: %w", out, err)
	}
	n, err := writeCVSSDB(paths, f, strings.HasSuffix(strings.ToLower(out), ".gz"))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "synapse-cli: built CVSS DB %s – %d CVE entries from %d file(s)\n", out, n, len(paths))
	return nil
}

// writeCVSSDB writes the database and closes destination, returning the first error.
func writeCVSSDB(paths []string, destination io.WriteCloser, compressed bool) (n int, err error) {
	defer func() {
		if closeErr := destination.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("close CVSS database: %w", closeErr)
		}
	}()
	if !compressed {
		return nvd.BuildDB(paths, destination)
	}
	gz := gzip.NewWriter(destination)
	n, err = nvd.BuildDB(paths, gz)
	if err != nil {
		return n, err
	}
	if err := gz.Close(); err != nil {
		return n, fmt.Errorf("finish gzip CVSS database: %w", err)
	}
	return n, nil
}

func runInventory(dir string) error {
	// Wire the synapse-ast sidecar so non-Go languages get accurate function counts too. If the binary is
	// absent or built without the tree-sitter backend, the provider reports unavailable and the inventory
	// falls back to Go-only function counts – no error.
	astBin := os.Getenv("SYNAPSE_AST_BIN") // else "synapse-ast" in PATH
	inv, err := codeinventory.New(codeinventory.WithASTProvider(ast.New(astBin))).Inventory(context.Background(), dir)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	fmt.Printf("\nSynapse code inventory – %s\n", dir)
	if len(inv.Languages) == 0 {
		fmt.Println("  (no source files detected)")
		return nil
	}
	fmt.Printf("  %-16s %8s %10s %10s %8s %10s\n", "language", "files", "code", "comment", "blank", "functions")
	printInvRow := func(li measure.LanguageInventory) {
		fn := "n/a"
		if li.FunctionsKnown {
			fn = strconv.Itoa(li.Functions)
		}
		fmt.Printf("  %-16s %8d %10d %10d %8d %10s\n", li.Language, li.Files, li.CodeLines, li.CommentLines, li.BlankLines, fn)
	}
	for _, li := range inv.Languages {
		printInvRow(li)
	}
	printInvRow(inv.Totals())
	fmt.Println("  functions: Go counted in-process; Java/JavaScript/Python via the synapse-ast sidecar")
	fmt.Println("             (set SYNAPSE_AST_BIN, or have `synapse-ast` on PATH); other languages show n/a")
	return nil
}

// runMetrics prints per-function complexity (cyclomatic + cognitive) hotspots for a local source tree and
// optionally gates on cyclomatic complexity. Backed by the synapse-ast sidecar; if it is absent or built
// without the tree-sitter backend, this reports that and (for the gate) does not fail.
func runMetrics(args []string) error {
	dir := args[0]
	failOn := 0 // 0 = no gate
	top := 10
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--fail-on-complexity" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				return usageFailed("--fail-on-complexity wants a positive integer, got %q", args[i+1])
			}
			failOn = n
			i++
		case args[i] == "--top" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return usageFailed("--top wants a non-negative integer, got %q", args[i+1])
			}
			top = n
			i++
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}

	astBin := os.Getenv("SYNAPSE_AST_BIN")
	report, available, err := ast.New(astBin).Complexity(context.Background(), dir)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	fmt.Printf("\nSynapse code complexity – %s\n", dir)
	if !available {
		fmt.Println("  the synapse-ast sidecar is unavailable (build it with cgo, or set SYNAPSE_AST_BIN); no complexity computed")
		return nil
	}
	if len(report.Functions) == 0 {
		fmt.Println("  (no functions detected in supported languages)")
		return nil
	}
	if report.Truncated {
		fmt.Println("  ! result truncated at the file cap; counts are a lower bound")
	}
	partial := 0
	for _, f := range report.Files {
		if f.ParseError {
			partial++
		}
	}
	if partial > 0 {
		fmt.Printf("  ! %d file(s) did not parse completely; functions in them can be missing\n", partial)
	}
	fmt.Printf("  functions: %d · highest cyclomatic: %d\n", len(report.Functions), report.MaxCyclomatic())
	fmt.Printf("  top %d by cyclomatic complexity:\n", top)
	fmt.Printf("    %-4s %-4s  %-10s %s\n", "cyc", "cog", "language", "function (file:line)")
	for _, f := range report.TopByCyclomatic(top) {
		fmt.Printf("    %-4d %-4d  %-10s %s (%s:%d)\n", f.Cyclomatic, f.Cognitive, f.Language, f.Name, f.File, f.Line)
	}
	if failOn > 0 {
		over := report.OverCyclomatic(failOn)
		if len(over) > 0 {
			return gateFailed("%d function(s) exceed cyclomatic complexity %d (highest %d)", len(over), failOn, report.MaxCyclomatic())
		}
	}
	return nil
}

// runDuplication prints a copy-paste (clone) report for a local source tree and optionally gates on the
// duplicated-lines density. Pure-Go, read-only; no DB, no sidecar.
func runDuplication(args []string) error {
	dir := args[0]
	if strings.HasPrefix(dir, "-") {
		return usageFailed("first argument must be a path, got option %q", dir)
	}
	minTokens := duplication.DefaultMinTokens
	failOnPct := -1.0 // <0 = no gate
	top := 10
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--min-tokens" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				return usageFailed("--min-tokens wants a positive integer, got %q", args[i+1])
			}
			minTokens = n
			i++
		case args[i] == "--fail-on-duplication" && i+1 < len(args):
			p, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || math.IsNaN(p) || math.IsInf(p, 0) || p < 0 {
				return usageFailed("--fail-on-duplication wants a finite non-negative percentage, got %q", args[i+1])
			}
			failOnPct = p
			i++
		case args[i] == "--top" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return usageFailed("--top wants a non-negative integer, got %q", args[i+1])
			}
			top = n
			i++
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}

	report, err := duplication.New(minTokens).Duplication(context.Background(), dir)
	if err != nil {
		return fmt.Errorf("duplication: %w", err)
	}
	fmt.Printf("\nSynapse code duplication – %s\n", dir)
	if report.Truncated {
		fmt.Println("  ! result truncated at the file cap; metrics are a lower bound")
	}
	fmt.Printf("  duplicated blocks: %d · duplicated lines: %d / %d code lines · density: %.1f%% · files: %d (min-tokens %d)\n",
		len(report.Blocks), report.DuplicatedLines, report.TotalLines, report.Density(), report.Files, minTokens)
	if len(report.Blocks) > 0 {
		fmt.Printf("  top %d duplicated blocks:\n", top)
		for _, b := range report.TopBlocks(top) {
			fmt.Printf("    %d tokens, %d places:\n", b.Tokens, len(b.Occurrences))
			for _, o := range b.Occurrences {
				fmt.Printf("      %s:%d-%d\n", o.File, o.StartLine, o.EndLine)
			}
		}
	}
	if failOnPct >= 0 && report.Density() > failOnPct {
		return gateFailed("duplicated-lines density %.1f%% exceeds %.1f%%", report.Density(), failOnPct)
	}
	return nil
}

// runQuality runs the maintainability + reliability rules (plus duplication and, when the synapse-ast
// sidecar is available, high-complexity) over a local source tree and reports the findings, optionally
// emitting SARIF or gating on severity.
func runQuality(args []string) error { return runQualityTo(os.Stdout, args) }

// runQualityTo is runQuality with the report stream injected, so a test can assert what was written.
// The report (SARIF or the human summary) is ALWAYS written before the --fail-on decision: the gate
// result belongs in the exit code, and a caller redirecting stdout to a file must still get the report
// on a failing gate.
func runQualityTo(w io.Writer, args []string) error {
	dir := args[0]
	if strings.HasPrefix(dir, "-") {
		return usageFailed("first argument must be a path, got option %q", dir)
	}
	failOn := ""
	sarifOut := false
	includeTestSmells := false
	complexityMin := codequality.DefaultComplexityThreshold
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--fail-on" && i+1 < len(args):
			failOn = args[i+1]
			i++
		case args[i] == "--min-complexity" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				return usageFailed("--min-complexity wants a positive integer, got %q", args[i+1])
			}
			complexityMin = n
			i++
		case args[i] == "--sarif":
			sarifOut = true
		case args[i] == "--include-test-smells":
			includeTestSmells = true
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}
	if failOn != "" {
		switch shared.Severity(failOn) {
		case "critical", "high", "medium", "low", "info":
		default:
			return fmt.Errorf("invalid --fail-on %q (want critical|high|medium|low|info)", failOn)
		}
	}

	astProvider := ast.New(os.Getenv("SYNAPSE_AST_BIN"))
	svc := codequality.New(
		codeanalysis.New(),
		codequality.WithDuplication(duplication.New(0)),
		codequality.WithComplexity(astProvider, complexityMin),
		codequality.WithBugs(astProvider),
		codequality.WithStructuralAnalyzer(astProvider),
		codequality.WithTestScopedSmells(includeTestSmells),
		codequality.WithCoupling(coupling.New(jsimports.New())),
	)
	qualityReport, analysisErr := svc.BuildReport(context.Background(), dir)
	if analysisErr != nil && len(qualityReport.ASTCoverage) == 0 {
		return fmt.Errorf("quality: %w", analysisErr)
	}
	if err := requireReadable("code analysis", qualityReport.Unreadable); err != nil {
		return fmt.Errorf("quality: %w", err)
	}
	findings := qualityReport.Findings

	if sarifOut {
		ruleMeta, rerr := exportcompose.SARIFRuleMeta(context.Background())
		if rerr != nil {
			return fmt.Errorf("load rule catalog for sarif: %w", rerr)
		}
		opts := exportuc.SARIFOptions{RuleMeta: ruleMeta, SourceLine: sarifSourceLines(dir)}
		if len(qualityReport.ASTCoverage) > 0 {
			opts.RunProperties = map[string]any{"synapse.astCoverage": qualityReport.ASTCoverage}
		}
		out, merr := exportuc.MarshalSARIF(findings, buildinfo.App(), opts)
		if merr != nil {
			return fmt.Errorf("encode sarif: %w", merr)
		}
		if _, werr := w.Write(append(out, '\n')); werr != nil {
			return fmt.Errorf("write sarif: %w", werr)
		}
	} else {
		byKind := map[finding.Kind]int{}
		for _, f := range findings {
			byKind[f.Kind]++
		}
		var rep bytes.Buffer
		fmt.Fprintf(&rep, "\nSynapse code quality – %s\n", dir)
		fmt.Fprintf(&rep, "  findings: %d (quality: %d, reliability: %d, sast: %d)\n", len(findings), byKind[finding.KindQuality], byKind[finding.KindReliability], byKind[finding.KindSAST])
		for _, outcome := range qualityReport.ASTCoverage {
			fmt.Fprintf(&rep, "  AST %s: %s", outcome.Dimension, outcome.Status)
			if outcome.Reason != "" {
				fmt.Fprintf(&rep, " (%s)", outcome.Reason)
			}
			fmt.Fprintln(&rep)
		}
		if qualityReport.Coupling != nil {
			if ce, ok := qualityReport.Coupling.MaxEfferent(); ok {
				instability, instabilityOK := qualityReport.Coupling.MaxInstability()
				if instabilityOK {
					fmt.Fprintf(&rep, "  coupling: %d modules, max Ce %d, max instability %.2f\n", len(qualityReport.Coupling.Modules), ce, instability)
				} else {
					fmt.Fprintf(&rep, "  coupling: %d isolated modules, max Ce %d\n", len(qualityReport.Coupling.Modules), ce)
				}
			} else {
				fmt.Fprintf(&rep, "  coupling: unavailable (%d collection gap(s))\n", len(qualityReport.Coupling.Gaps))
			}
		}
		if !includeTestSmells {
			fmt.Fprintln(&rep, "  note: info-severity smells in test code are hidden (--include-test-smells to show)")
		}
		for _, f := range findings {
			fmt.Fprintf(&rep, "    [%-8s %-11s] %s\n", f.Severity, f.Kind, f.Title)
		}
		if _, werr := w.Write(rep.Bytes()); werr != nil {
			return fmt.Errorf("write report: %w", werr)
		}
	}

	if analysisErr != nil {
		return fmt.Errorf("quality: %w", analysisErr)
	}
	// Gate LAST, on purpose: the report above is already out, so a non-zero exit never costs the caller
	// the findings it is exiting over.
	if failOn != "" {
		gate := shared.SeverityRank(shared.Severity(failOn))
		over := 0
		for _, f := range findings {
			if shared.SeverityRank(f.Severity) >= gate {
				over++
			}
		}
		if over > 0 {
			return gateFailed("%d code-quality finding(s) at or above %s", over, failOn)
		}
	}
	return nil
}

// runRating computes the deterministic A-E health grades (security / reliability / maintainability) and
// the technical-debt estimate for a local source tree, from the code-quality findings + first-party SAST
// + the code-size inventory. Read-only, no DB.
// sastAnalyzer builds the pattern SAST analyzer, honouring SYNAPSE_SAST_SOURCE_BUDGET_BYTES. The default
// retained-source budget never binds on an ordinary repository but does on a monorepo, where the unretained
// part of the tree is scanned by no rule; the scan says how many files that was, and this is the knob that
// closes it for an operator willing to pay the memory.
// requireReadable fails quality, rating and gate when an analyzer could not read part of the tree. Those
// commands report no coverage, so a grade or a passed gate over the readable part would read as a verdict on
// the whole tree. A scan instead reports the gap as partial coverage and keeps going.
func requireReadable(analyzer string, u ports.UnreadablePaths) error {
	if u.Total == 0 {
		return nil
	}
	shown := strings.Join(u.Paths, ", ")
	if more := u.Total - len(u.Paths); more > 0 {
		shown += fmt.Sprintf(", and %d more", more)
	}
	return fmt.Errorf("%s could not read %d path(s) below the target: %s; make them readable to the user running the command", analyzer, u.Total, shown)
}

// writeSASTWarnings prints the static-analysis warnings of rating and gate in the form scan uses for
// its source warnings.
func writeSASTWarnings(w io.Writer, report ports.SASTSourceReport) {
	if msg := report.SkippedWarning(); msg != "" {
		_, _ = fmt.Fprintf(w, "synapse-cli: warning: %s\n", msg)
	}
	if report.OversizedFiles.Total > 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli: WARNING %s\n", report.OversizedWarning())
	}
}

// sastAnalyzer builds the pattern SAST analyzer from the SAST settings: the retained-source budget and the
// finding budget. A malformed typed setting (Load would keep the default, so a malformed budget would run
// unnoticed) and an out-of-range finding budget are invalid invocations, so nothing is analyzed.
func sastAnalyzer(cfg config.Config) (*sast.Analyzer, error) {
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return nil, usageFailed("%v", err)
	}
	if err := cfg.ValidateSASTFindingBudget(); err != nil {
		return nil, usageFailed("%v", err)
	}
	a, err := sast.New().WithSourceBudget(cfg.SASTSourceBudgetBytes).WithFindingBudget(cfg.SASTFindingBudget())
	if err != nil {
		return nil, usageFailed("%v", err)
	}
	return a, nil
}

func runRating(args []string) error {
	dir := args[0]
	if strings.HasPrefix(dir, "-") {
		return usageFailed("first argument must be a path, got option %q", dir)
	}
	jsonOut := false
	failBelow := ""
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			jsonOut = true
		case args[i] == "--fail-below" && i+1 < len(args):
			failBelow = strings.ToUpper(args[i+1])
			i++
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}
	// The finding budget is a usage setting: an invalid value is exit 2 before the target is read, so a
	// bad budget is reported as such even when the target does not exist.
	analyzer, err := sastAnalyzer(config.Load())
	if err != nil {
		return err
	}
	// The standalone CLI is the single-tenant deployment boundary. Bind the same canonical tenant
	// the API's in-memory mode uses so optional tenant-aware services (including SLA governance) do
	// not need a weaker persistence contract just for dogfood scans.
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)

	inv, err := codeinventory.New().Inventory(ctx, dir)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	loc := inv.Totals().CodeLines

	astProvider := ast.New(os.Getenv("SYNAPSE_AST_BIN"))
	svc := codequality.New(
		codeanalysis.New(),
		codequality.WithDuplication(duplication.New(0)),
		codequality.WithComplexity(astProvider, codequality.DefaultComplexityThreshold),
		codequality.WithBugs(astProvider),
		codequality.WithStructuralAnalyzer(astProvider),
	)
	qualityReport, err := svc.BuildReport(ctx, dir)
	if err != nil {
		return fmt.Errorf("code quality: %w", err)
	}
	if err := requireReadable("code analysis", qualityReport.Unreadable); err != nil {
		return fmt.Errorf("code quality: %w", err)
	}
	findings := qualityReport.Findings
	// First-party security signal for the security grade (SCA dep vulns fold in when rating runs over a
	// full scan's findings; this standalone command uses the SAST analyzer).
	sastReport, err := analyzer.AnalyzeSourceReport(ctx, dir)
	if err != nil {
		return fmt.Errorf("sast: %w", err)
	}
	// SAST reads paths code analysis skips (a vendored-looking directory, .vscode), so its gap is checked
	// on its own: a security grade over a file it could not read would read as clean.
	if err := requireReadable("static analysis", sastReport.Unreadable); err != nil {
		return fmt.Errorf("sast: %w", err)
	}
	writeSASTWarnings(os.Stderr, sastReport)
	sastRaws := sastReport.Findings
	for _, sr := range sastRaws {
		findings = append(findings, finding.Finding{Kind: finding.KindSAST, Severity: sr.Severity})
	}

	rep := rating.Compute(findings, loc)
	// A capped analysis reported a lower bound of findings, so the security grade is a best case unless it
	// is already the worst grade.
	securityBestCase := sastReport.Truncated && !securityGradeSettled(rep)

	if jsonOut {
		out := ratingOutput{Report: rep, SecurityBestCase: securityBestCase}
		if securityBestCase {
			out.Incomplete = "static_analysis_capped"
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return fmt.Errorf("encode json: %w", err)
		}
	} else {
		fmt.Printf("\nSynapse code health – %s\n", dir)
		if securityBestCase {
			fmt.Printf("  ! %s\n", cappedSASTNote)
			fmt.Printf("  security:        %s or worse\n", rep.Security)
		} else {
			fmt.Printf("  security:        %s\n", rep.Security)
		}
		fmt.Printf("  reliability:     %s\n", rep.Reliability)
		fmt.Printf("  maintainability: %s\n", rep.Maintainability)
		fmt.Printf("  technical debt:  %dh %dm (ratio %.1f%% of ~%d code lines)\n", rep.TechDebtMinutes/60, rep.TechDebtMinutes%60, rep.DebtRatioPct, rep.LinesOfCode)
	}

	if failBelow != "" {
		order := map[string]int{"A": 1, "B": 2, "C": 3, "D": 4, "E": 5}
		threshold, ok := order[failBelow]
		if !ok {
			return usageFailed("--fail-below wants a grade A-E, got %q", failBelow)
		}
		worst := 0
		for _, g := range []rating.Grade{rep.Security, rep.Reliability, rep.Maintainability} {
			if order[string(g)] > worst {
				worst = order[string(g)]
			}
		}
		if worst > threshold {
			// Findings a capped analysis missed can only lower a grade, so a grade already below the bar
			// fails whatever they were.
			return gateFailed("a health grade is below %s (security %s, reliability %s, maintainability %s)", failBelow, rep.Security, rep.Reliability, rep.Maintainability)
		}
		// The printed grade stays a best case, but the bar is decided whenever no reachable grade falls
		// below it: missed findings can only move security toward E, and no grade lies below E.
		if securityBestCase && threshold < worstGradeValue {
			return fmt.Errorf("no verdict for --fail-below %s: %s, so security %s may still fall below it; narrow the target, or raise SYNAPSE_SAST_SOURCE_BUDGET_BYTES if the source budget was the cap, so the analysis completes",
				failBelow, cappedSASTNote, rep.Security)
		}
	}
	return nil
}

// runGate is the unified Clean-as-You-Code quality gate: it gathers the code-quality + first-party
// security findings, applies the rule profile (.synapse-rules.yaml), optionally scopes to new/changed
// code (git diff vs a base ref), builds the metric snapshot (+ ratings + duplication density), and
// evaluates the quality gate (.synapse-gate.yaml or the built-in default). Exits non-zero when the gate
// fails, printing the exact conditions that failed.
func runGate(args []string) error {
	dir := args[0]
	if strings.HasPrefix(dir, "-") {
		return usageFailed("first argument must be a path, got option %q", dir)
	}
	newCodeOnly := false
	base := "origin/main"
	gatePath := filepath.Join(dir, ".synapse-gate.yaml")
	rulesPath := filepath.Join(dir, ".synapse-rules.yaml")
	covPath := ""
	markdown := false
	decorate := false
	dryRun := false
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--new-code-only":
			newCodeOnly = true
		case args[i] == "--decorate":
			decorate = true
		case args[i] == "--dry-run":
			dryRun = true
		case args[i] == "--base" && i+1 < len(args):
			base = args[i+1]
			i++
		case args[i] == "--gate" && i+1 < len(args):
			gatePath = args[i+1]
			i++
		case args[i] == "--rules" && i+1 < len(args):
			rulesPath = args[i+1]
			i++
		case args[i] == "--coverage" && i+1 < len(args):
			covPath = args[i+1]
			i++
		case args[i] == "--format" && i+1 < len(args):
			if args[i+1] != "markdown" && args[i+1] != "text" {
				return usageFailed("--format wants text|markdown, got %q", args[i+1])
			}
			markdown = args[i+1] == "markdown"
			i++
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}
	// The finding budget is a usage setting: an invalid value is exit 2 before the target is read, so a
	// bad budget is reported as such even when the target does not exist.
	analyzer, err := sastAnalyzer(config.Load())
	if err != nil {
		return err
	}
	ctx := context.Background()

	// 1. Gather findings: code quality (quality+reliability, + duplication/complexity bridges) + SAST.
	astProvider := ast.New(os.Getenv("SYNAPSE_AST_BIN"))
	svc := codequality.New(
		codeanalysis.New(),
		codequality.WithDuplication(duplication.New(0)),
		codequality.WithComplexity(astProvider, codequality.DefaultComplexityThreshold),
		codequality.WithBugs(astProvider),
		codequality.WithStructuralAnalyzer(astProvider),
		codequality.WithCoupling(coupling.New(jsimports.New())),
	)
	qualityReport, err := svc.BuildReport(ctx, dir)
	if err != nil {
		return fmt.Errorf("code quality: %w", err)
	}
	if err := requireReadable("code analysis", qualityReport.Unreadable); err != nil {
		return fmt.Errorf("code quality: %w", err)
	}
	findings := qualityReport.Findings
	// The new-code diff is read before static analysis so the analysis can be scoped to it: a whole-tree
	// analysis spends its finding budget on the backlog before the new-code filter runs, and a capped result
	// leaves the gate with no verdict on a change that is clean.
	var changed gitdiff.ChangedLines
	if newCodeOnly {
		var derr error
		changed, derr = gitdiff.Changed(ctx, dir, base)
		if derr != nil {
			return fmt.Errorf("new-code diff: %w", derr)
		}
	}
	if newCodeOnly {
		analyzer = analyzer.WithScope(newCodeSASTScope{changed: changed})
	}
	sastReport, err := analyzer.AnalyzeSourceReport(ctx, dir)
	if err != nil {
		return fmt.Errorf("sast: %w", err)
	}
	// SAST reads paths code analysis skips (a vendored-looking directory, .vscode), so its gap is checked
	// on its own: a security grade over a file it could not read would read as clean.
	if err := requireReadable("static analysis", sastReport.Unreadable); err != nil {
		return fmt.Errorf("sast: %w", err)
	}
	writeSASTWarnings(os.Stderr, sastReport)
	sastRaws := sastReport.Findings
	for _, sr := range sastRaws {
		findings = append(findings, sastGateFinding(sr))
	}

	// 2. Apply the rule profile (enable/disable + severity override).
	profile, _, err := qualityprofile.LoadProfile(rulesPath)
	if err != nil {
		return fmt.Errorf("load rules profile: %w", err)
	}
	findings = profile.Apply(findings)

	// 3. Scope to new/changed code if requested (Clean as You Code): the gate then judges only what this
	// change introduced. Ratings are computed over the SAME scope, so "reliability_rating A" means "no
	// reliability issue in new code", the adoption-friendly semantic.
	scoped := findings
	if newCodeOnly {
		scoped = filterNewCode(findings, changed)
	}

	// 4. Ratings over the scope + whole-codebase duplication density.
	inv, err := codeinventory.New().Inventory(ctx, dir)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	loc := inv.Totals().CodeLines
	if newCodeOnly {
		loc = 0
		for _, lines := range changed {
			loc += len(lines)
		}
	}
	rep := rating.Compute(scoped, loc)
	dupRep, err := duplication.New(0).Duplication(ctx, dir)
	if err != nil {
		return fmt.Errorf("duplication: %w", err)
	}

	// 5. Coverage (optional): overall line coverage, or coverage on new code when scoping to a diff.
	coverageMeasured := false
	var snapCoverage float64
	var lc coverage.LineCoverage
	if covPath != "" {
		var covRep measure.CoverageReport
		var cerr error
		covRep, lc, cerr = coverage.ParseWithOptions(covPath, coverage.Options{GoModulePath: goModulePath(dir)})
		if cerr != nil {
			return fmt.Errorf("coverage: %w", cerr)
		}
		if newCodeOnly && changed != nil {
			if pct, ok := lc.NewCodePercent(changed); ok {
				snapCoverage = pct
				coverageMeasured = true
			} else {
				// No changed line matched the report (paths differ, or the diff touched no measurable
				// line). Note it so an operator is not misled by a silently-absent coverage condition.
				fmt.Fprintln(os.Stderr, "synapse-cli: note: coverage report matched no changed line (check its paths are repo-relative); coverage condition skipped")
			}
		} else {
			snapCoverage = covRep.Percent()
			coverageMeasured = true
		}
	}

	// 6. Build the snapshot + evaluate the gate.
	snap := buildSnapshot(findings, scoped, rep, dupRep.Density())
	if qualityReport.Coupling != nil {
		if value, ok := qualityReport.Coupling.MaxEfferent(); ok {
			snap[qualitygate.MetricMaxEfferentCoupling] = float64(value)
		}
		if value, ok := qualityReport.Coupling.MaxInstability(); ok {
			snap[qualitygate.MetricMaxInstability] = value
		}
	}
	if coverageMeasured {
		snap[qualitygate.MetricCoveragePct] = snapCoverage
	}
	if newCodeOnly && changed != nil {
		applyNewCodeMetrics(snap, lc, &dupRep, changed)
	}
	gate, found, err := qualityprofile.LoadGate(gatePath)
	if err != nil {
		return fmt.Errorf("load gate: %w", err)
	}
	if !found {
		gate = qualitygate.Default()
	}
	result := qualitygate.Evaluate(gate, snap)
	// A capped static analysis reported a lower bound of findings. So did a new-code-scoped one for a
	// whole-codebase metric such as total_critical, since it never read the lines outside the change. A
	// failure that more findings cannot undo still stands, while an undecided gate renders a no-verdict
	// heading and still blocks check decoration as failed so neither the summary nor the PR check reads green.
	scopedTotal := newCodeOnly && hasWholeTreeCondition(gate)
	verdict := assessGate(result, sastReport.Truncated, newCodeOnly)
	if verdict.noVerdict() {
		result.Passed = false
	}
	decision := qualitygate.DecisionPassed
	switch {
	case verdict.noVerdict():
		decision = qualitygate.DecisionNoVerdict
	case !result.Passed:
		decision = qualitygate.DecisionFailed
	}

	scopeLabel := "whole codebase"
	if newCodeOnly {
		scopeLabel = "new code vs " + base
	}
	covLabel := "n/a"
	if coverageMeasured {
		covLabel = fmt.Sprintf("%.1f%%", snapCoverage)
	}
	summary := qualitygate.RenderMarkdownWithUnresolved(scopeLabel, rep, fmt.Sprintf("%.1f%%", dupRep.Density()), covLabel, result, decision, verdict.conditionOpen)
	if sastReport.Truncated {
		summary += "\n> **Incomplete:** " + cappedSASTNote + ".\n"
	}
	if scopedTotal {
		summary += "\n> **Incomplete:** " + scopedTotalNote + ".\n"
	}
	if markdown {
		fmt.Print(summary)
	} else {
		fmt.Printf("\nSynapse quality gate – %s (%s)\n", dir, scopeLabel)
		if sastReport.Truncated {
			fmt.Printf("  ! %s\n", cappedSASTNote)
		}
		if scopedTotal {
			fmt.Printf("  ! %s\n", scopedTotalNote)
		}
		fmt.Printf("  ratings: security %s · reliability %s · maintainability %s · duplication %.1f%% · coverage %s\n", rep.Security, rep.Reliability, rep.Maintainability, dupRep.Density(), covLabel)
		for _, cr := range result.Results {
			fmt.Printf("  [%s] %s (%s)\n", verdict.conditionMark(cr), cr.Condition, conditionActual(cr))
		}
	}
	decorator, decErr := buildGateDecorator(os.Getenv, decorate, dryRun)
	if decErr != nil {
		// A decoration misconfiguration must never fail the gate; report it and continue.
		fmt.Fprintf(os.Stderr, "warning: PR decoration is not configured; the quality gate result is unchanged: %v\n", decErr)
	}
	triggerGateDecorationFromEnv(ctx, decorator, result, summary, scoped)
	if !result.Passed {
		return verdict.failure()
	}
	if !markdown {
		fmt.Println("  quality gate PASSED")
	}
	return nil
}

// runCoverage parses a coverage report (lcov / cobertura / jacoco, auto-detected) and prints the overall
// line coverage + the least-covered files, optionally gating on a minimum percentage.
func runCoverage(args []string) error {
	path := args[0]
	if strings.HasPrefix(path, "-") {
		return usageFailed("first argument must be a report file, got option %q", path)
	}
	failBelow := -1.0
	top := 10
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--fail-below" && i+1 < len(args):
			p, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || math.IsNaN(p) || p < 0 || p > 100 {
				return usageFailed("--fail-below wants a finite percentage 0-100, got %q", args[i+1])
			}
			failBelow = p
			i++
		case args[i] == "--top" && i+1 < len(args):
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return usageFailed("--top wants a non-negative integer, got %q", args[i+1])
			}
			top = n
			i++
		default:
			return usageFailed("unknown or incomplete option %q", args[i])
		}
	}
	rep, _, err := coverage.Parse(path)
	if err != nil {
		return fmt.Errorf("coverage: %w", err)
	}
	fmt.Printf("\nSynapse coverage – %s\n", path)
	fmt.Printf("  line coverage: %.1f%% (%d/%d lines, %d files)\n", rep.Percent(), rep.CoveredLines, rep.TotalLines, len(rep.Files))
	least := rep.LeastCovered(top)
	if len(least) > 0 {
		fmt.Printf("  least covered:\n")
		for _, f := range least {
			fmt.Printf("    %6.1f%%  %s (%d/%d)\n", f.Percent(), f.File, f.CoveredLines, f.TotalLines)
		}
	}
	if failBelow >= 0 && rep.Percent() < failBelow {
		return gateFailed("line coverage %.1f%% is below %.1f%%", rep.Percent(), failBelow)
	}
	return nil
}

// conditionActual renders what a condition was compared against. An unmeasured condition has no value:
// printing "actual 0" there would read as a measurement of zero, which is the misreading the gate refuses.
func conditionActual(cr qualitygate.ConditionResult) string {
	if cr.Unmeasured {
		return "no data"
	}
	return fmt.Sprintf("actual %g", cr.Actual)
}

// filterNewCode keeps only line-anchored findings that sit on a changed line.
// SourceLocation (when valid) is preferred over DedupKey parsing so text:*
// findings that carry structured SourceLocation are handled correctly.
func filterNewCode(findings []finding.Finding, changed gitdiff.ChangedLines) []finding.Finding {
	var out []finding.Finding
	for _, f := range findings {
		file, line, ok := findingFileLine(f)
		if !ok {
			continue // not line-anchored (e.g. SCA): not attributable to a changed line
		}
		if changed.Has(file, line) {
			out = append(out, f)
		}
	}
	return out
}

// findingFileLine extracts the source file and 1-based line from a finding.
// SourceLocation is preferred when it validates; DedupKey is the fallback.
func findingFileLine(f finding.Finding) (string, int, bool) {
	if f.SourceLocation != nil && f.SourceLocation.Validate() == nil {
		return f.SourceLocation.File, f.SourceLocation.StartLine, true
	}
	return qualitygate.FileLineOf(f.DedupKey)
}

// sastGateFinding is the gate's view of a static-analysis finding. newCodeSASTScope locates findings through
// it, so the scope keeps exactly what filterNewCode would.
func sastGateFinding(sr ports.SASTRawFinding) finding.Finding {
	return finding.Finding{
		Kind:           finding.KindSAST,
		Severity:       sr.Severity,
		RuleKey:        sr.RuleID,
		DedupKey:       "sast:" + sr.RuleID + ":" + sr.File + ":" + strconv.Itoa(sr.Line),
		SourceLocation: sastLocation(sr.File, sr.Line),
	}
}

// newCodeSASTScope limits static analysis to the lines a change introduced. It locates a line the way
// filterNewCode locates a finding, so it keeps at least every finding the filter keeps; the filter still
// runs on the result and drops anything the scope over-included.
type newCodeSASTScope struct{ changed gitdiff.ChangedLines }

func (s newCodeSASTScope) IncludesLine(rel string, line int) bool {
	file, l, ok := findingFileLine(sastGateFinding(ports.SASTRawFinding{File: rel, Line: line, RuleID: "scope"}))
	return ok && s.changed.Has(file, l)
}

// IncludesFile over-includes a path it cannot locate directly (a notebook cell), so a file is only left out
// when no finding in it can match a changed line.
func (s newCodeSASTScope) IncludesFile(rel string) bool {
	loc := sastLocation(rel, 1)
	if loc == nil {
		return true
	}
	_, ok := s.changed[loc.File]
	return ok
}

func sastLocation(file string, line int) *finding.SourceLocation {
	file = strings.ReplaceAll(file, "\\", "/")
	canonical, err := measure.CanonicalPath(file)
	if err != nil || canonical == "" || canonical != file || line < 1 {
		return nil
	}
	return &finding.SourceLocation{File: file, StartLine: line, EndLine: line}
}

// applyNewCodeMetrics writes new_coverage and new_duplication when the run is scoped to a diff, each only
// when it could be measured. The gate fails a condition on either as "no data" when the key is absent,
// so writing a 0 here would be the silent pass that rule exists to prevent: no coverage report, or a diff
// no report line matches, leaves new_coverage unset; new_duplication needs at least one changed line.
// (In new-code mode `coverage` also carries the new-code percentage, as it always has; the new key is the
// one a Clean-as-You-Code gate names.)
func applyNewCodeMetrics(snap qualitygate.Snapshot, lc coverage.LineCoverage, dup *measure.DuplicationReport, changed gitdiff.ChangedLines) {
	if lc != nil {
		if pct, ok := lc.NewCodePercent(changed); ok {
			snap[qualitygate.MetricNewCoverage] = pct
		}
	}
	if pct, ok := measure.NewCodeDuplicationPercent(dup, changed); ok {
		snap[qualitygate.MetricNewDuplication] = pct
	}
}

// goModulePath returns the `module` directive of dir/go.mod, or "" when there is none. A Go -coverprofile
// names files by import path, and the module path is what turns those back into the repo-relative paths
// the rest of the gate keys on. Any read or parse failure is "" — the profile then keeps its import
// paths, which is the same as not knowing the module, never an error on a non-Go tree.
func goModulePath(dir string) string {
	path := filepath.Join(dir, "go.mod")
	// A FIFO or device named go.mod would block ReadFile with no writer; the same guard the reachability
	// cache applies to manifests it reads.
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the operator-supplied scan root, regular file checked above
	if err != nil {
		return ""
	}
	return modfile.ModulePath(data)
}

// buildSnapshot turns the scoped findings + ratings + duplication into gate metrics. The new_* counters
// come from the scoped findings; total_critical is whole-codebase by definition, so it counts every
// finding the analysis produced, scoped or not. It is always set, because the gate reads an absent counter
// as 0 and a critical finding left out of the snapshot would let `total_critical <= 0` pass. Under
// --new-code-only static analysis reads only the changed lines, so the count is a lower bound there and
// runGate withholds a pass on it (see assessGate).
func buildSnapshot(all, scoped []finding.Finding, rep rating.Report, dupDensity float64) qualitygate.Snapshot {
	s := qualitygate.Snapshot{}
	s[qualitygate.MetricTotalCritical] = 0
	for _, f := range all {
		if f.Severity == shared.SeverityCritical {
			s[qualitygate.MetricTotalCritical]++
		}
	}
	securityKind := map[finding.Kind]bool{
		finding.KindSCA: true, finding.KindSAST: true, finding.KindSecret: true,
		finding.KindMisconfig: true, finding.KindExploitation: true, finding.KindDAST: true,
	}
	for _, f := range scoped {
		s[qualitygate.MetricNewIssues]++
		switch f.Severity {
		case shared.SeverityCritical:
			s[qualitygate.MetricNewCritical]++
		case shared.SeverityHigh:
			s[qualitygate.MetricNewHigh]++
		case shared.SeverityMedium:
			s[qualitygate.MetricNewMedium]++
		}
		if f.Kind == finding.KindSecret {
			s[qualitygate.MetricNewSecret]++
		}
		if securityKind[f.Kind] {
			s[qualitygate.MetricNewVulnerability]++
		}
	}
	s[qualitygate.MetricDuplicationPct] = dupDensity
	s[qualitygate.MetricSecurityRating] = gradeNum(rep.Security)
	s[qualitygate.MetricReliability] = gradeNum(rep.Reliability)
	s[qualitygate.MetricMaintainability] = gradeNum(rep.Maintainability)
	return s
}

func gradeNum(g rating.Grade) float64 {
	switch g {
	case rating.GradeA:
		return 1
	case rating.GradeB:
		return 2
	case rating.GradeC:
		return 3
	case rating.GradeD:
		return 4
	case rating.GradeE:
		return 5
	}
	return 0
}

// usageTo writes the usage to w. --help writes it to stdout and exits 0; a wrong invocation writes it
// to stderr and exits 2.
func usageTo(w io.Writer) {
	// The usage text is best-effort output; a write error on it is not actionable and must not
	// shadow the exit code the caller already decided.
	out := func(line string) { _, _ = fmt.Fprintln(w, line) }
	out("usage:")
	out("  synapse-cli doctor [path] [--json]       # offline pre-scan readiness: toolchain, markers, and dimension coverage")
	out("  synapse-cli scan <path|image-ref> [--image [--platform OS/ARCH[/VARIANT]|all]] [--offline] [--json] [--sarif] [--sarif-out FILE] [--mode full|vulnerabilities|licenses] [--fail-on critical|high|medium|low|info] [--fail-on-unknown] [--require-complete] [--min-confidence low|medium|high|very_high] [--base REF] [--include-test] [--verify-secrets] [--ignore-unfixed] [--detection-priority comprehensive|precise] [--server URL (--project KEY | --engagement ID) [--coverage FILE] [--push-source] [--push-sbom] [--asset ID] [--branch REF] [--run-url URL] [--ci-provider NAME] [--insecure-http]]")
	out("      --server   record the result on a Synapse server (token from SYNAPSE_API_TOKEN); needs --project, --engagement, or both")
	out("      --project KEY     record a project analysis: history, trend and the managed gate in the console pick it up (source scans only)")
	out("      --engagement ID   record the security findings on an engagement, where they appear under its Imported tab; works for an --image scan too")
	out("      --coverage FILE   record test coverage with the project analysis (lcov, cobertura or jacoco, auto-detected)")
	out("      --push-source     upload the scanned tree so the console's Code view can show it (needs --project)")
	out("      --push-sbom       import the generated SBOM into the engagement, which is how an image scan's component inventory shows up (needs --engagement)")
	out("      --asset ID        bind the ingested findings to a business asset (needs --engagement)")
	out("      --insecure-http   allow a plain-http --server that is not loopback (the token then travels in the clear)")
	out("      --sarif    write a SARIF 2.1.0 report to stdout (for GitHub code-scanning upload); --fail-on still sets the exit code")
	out("      --require-complete  fail after writing the report unless every required scan engine completed with complete coverage")
	out("      --sarif-out FILE  write the SARIF report to FILE and keep the human report on stdout, so a CI log still shows what was found; combines with --json or --sbom")
	out("      --image    treat the argument as a container image reference (pulled daemonlessly, in-process) instead of a local path")
	out("      --platform OS/ARCH[/VARIANT]|all  with --image: scan this platform of a multi-platform image (default linux/amd64); all scans every runnable platform, one report and gate each")
	out("      --offline  no network egress: skip live OSV, every registry resolver (npm/composer/poetry/bundler/maven/gradle), KEV/EPSS, online NVD, license metadata and AI triage; detect with the local sources only – the owned advisory store, plus Grype's pre-synced DB when SYNAPSE_DETECTION_SOURCES lists it (air-gapped / fast)")
	out("      --include-test  also fail the gate on findings in test/fixture/example paths (default: reported but exempt)")
	out("      --verify-secrets  actively confirm each detected credential is live via one read-only provider call (opt-in; sends the secret to its issuing provider; default off)")
	out("  synapse-cli publish-source [path] --server URL --project KEY --analysis ID  # stream server-inventoried source; token from SYNAPSE_API_TOKEN")
	out("  synapse-cli inventory <path>             # per-language code-size inventory (files, code/comment/blank lines, functions) – no DB")
	out("  synapse-cli metrics <path> [--fail-on-complexity N] [--top N]  # per-function cyclomatic+cognitive complexity (needs the synapse-ast sidecar)")
	out("  synapse-cli duplication <path> [--min-tokens N] [--fail-on-duplication PCT] [--top N]  # copy-paste detection (blocks, lines, density) – no DB")
	out("  synapse-cli quality <path> [--fail-on SEV] [--min-complexity N] [--include-test-smells] [--sarif]  # maintainability + reliability findings (+ duplication, + complexity via synapse-ast) – no DB")
	out("      --include-test-smells  also report info-severity smells in test code (suppressed by default)")
	out("  synapse-cli rating <path> [--json] [--fail-below GRADE]  # A-E health grades (security/reliability/maintainability) + technical debt – no DB")
	out("  synapse-cli gate <path> [--new-code-only] [--base REF] [--gate FILE] [--rules FILE] [--coverage FILE] [--format text|markdown]  # Clean-as-You-Code quality gate")
	out("  synapse-cli coverage <lcov|cobertura|jacoco file> [--fail-below PCT] [--top N]  # parse a coverage report (auto-detected)")
	out("  synapse-cli rulepack verify|replay|gate ...  # signed detection RulePack verification, fixture replay, and promotion gates")
	out("  synapse-cli sync-advisories <dir>        # ingest a local OSV dump into the owned advisory store (requires SYNAPSE_DB_DSN)")
	out("  synapse-cli sync-advisories --remote     # fetch + ingest app ecosystems from the OSV bulk bucket (requires SYNAPSE_DB_DSN)")
	out("  synapse-cli sync-advisories --remote-distros # fetch + ingest OS-package advisories (Debian/Alpine) from OSV (large; requires SYNAPSE_DB_DSN)")
	out("  synapse-cli sync-advisories --remote-secdb   # fetch + ingest Alpine's own secdb, which covers current apk branches far better than the OSV mirror (small; requires SYNAPSE_DB_DSN)")
	out("  synapse-cli sync-advisories --csaf <dir> # ingest local CSAF 2.0 revisions in path order (requires SYNAPSE_DB_DSN)")
	out("  synapse-cli build-cvss-db <out.jsonl[.gz]> <nvd-*.json[.gz]...>  # build an OFFLINE CVSS DB from NVD JSON feeds; use it via SYNAPSE_NVD_CVSS_DB to backfill CVSS with no network/rate-limit")
}

func usage() {
	usageTo(os.Stderr)
	os.Exit(2)
}

// scanSARIFOptions builds the SARIF options an image or directory scan's findings are exported
// with, shared by both SARIF call paths (--sarif/--sarif-out and the engagement push) so they
// attribute findings alike: an image scan carries its identity on the options, so the document
// names the platform the findings were found on and keeps the platforms dedupable apart.
func scanSARIFOptions(res *scauc.ScanResult, opts exportuc.SARIFOptions) exportuc.SARIFOptions {
	opts.Image = res.Image
	return opts
}

// runScan executes a scan and reports or exports its result.
func runScan() {
	if len(os.Args) < 3 {
		usage()
	}
	failOn := shared.Severity("high")
	mode := scauc.ScanModeFull
	priority := ""
	ignoreUnfixed := false
	image := false
	platform := ""
	offline := false
	jsonOut := false
	sarifOut := false
	sarifPath := ""
	sbomOut := false
	includeTest := false
	verifySecrets := false
	requireComplete := false
	failOnUnknown := false
	minConfidence := ""
	baseRef := ""
	baseExplicit := false
	push := pushTarget{token: strings.TrimSpace(os.Getenv("SYNAPSE_API_TOKEN"))}
	for i := 3; i < len(os.Args); i++ {
		switch {
		case os.Args[i] == "--insecure-http":
			push.insecureHTTP = true
		case os.Args[i] == "--server" && i+1 < len(os.Args):
			push.server = os.Args[i+1]
			i++
		case os.Args[i] == "--project" && i+1 < len(os.Args):
			push.project = os.Args[i+1]
			i++
		// Upload the scanned tree for the analysis this push creates. Without it the console's Code
		// view reports source as unavailable with reason not_retained, because the CLI pushes results
		// and not files. `synapse-cli publish-source` does the same thing as a separate step against
		// an analysis id; this does it in the same run, which is what a pipeline wants.
		case os.Args[i] == "--push-source":
			push.source = true
		// Record the scan's security findings on an engagement, through the server's own SARIF ingest.
		// Independent of --project: a pipeline may record code quality, engagement findings, or both.
		case os.Args[i] == "--engagement" && i+1 < len(os.Args):
			push.engagement = os.Args[i+1]
			i++
		case os.Args[i] == "--asset" && i+1 < len(os.Args):
			push.asset = os.Args[i+1]
			i++
		// Record test coverage with the analysis. lcov, cobertura and jacoco are auto-detected, the same
		// parser `synapse-cli gate --coverage` and the console's own upload use.
		case os.Args[i] == "--coverage" && i+1 < len(os.Args):
			push.coverage = os.Args[i+1]
			i++
		// Upload the generated SBOM to the engagement, so an image scan's component inventory shows on
		// the console beside its findings. Replaces the engagement's active imported SBOM.
		case os.Args[i] == "--push-sbom":
			push.sbom = true
		case os.Args[i] == "--branch" && i+1 < len(os.Args):
			push.ci.Branch = os.Args[i+1]
			i++
		case os.Args[i] == "--run-url" && i+1 < len(os.Args):
			push.ci.RunURL = os.Args[i+1]
			i++
		case os.Args[i] == "--ci-provider" && i+1 < len(os.Args):
			push.ci.Provider = os.Args[i+1]
			i++
		case os.Args[i] == "--fail-on" && i+1 < len(os.Args):
			failOn = shared.Severity(os.Args[i+1])
			i++
		case os.Args[i] == "--min-confidence" && i+1 < len(os.Args):
			minConfidence = os.Args[i+1]
			i++
		case os.Args[i] == "--base" && i+1 < len(os.Args):
			baseRef = os.Args[i+1]
			baseExplicit = true
			i++
		case os.Args[i] == "--include-test":
			includeTest = true
		case os.Args[i] == "--verify-secrets":
			verifySecrets = true
		case os.Args[i] == "--require-complete":
			requireComplete = true
		case os.Args[i] == "--fail-on-unknown":
			failOnUnknown = true
		case os.Args[i] == "--mode" && i+1 < len(os.Args):
			mode = os.Args[i+1]
			i++
		case os.Args[i] == "--detection-priority" && i+1 < len(os.Args):
			priority = os.Args[i+1]
			i++
		case os.Args[i] == "--ignore-unfixed":
			ignoreUnfixed = true
		case os.Args[i] == "--image":
			image = true
		case os.Args[i] == "--platform" && i+1 < len(os.Args):
			platform = os.Args[i+1]
			i++
		case os.Args[i] == "--offline":
			offline = true
		case os.Args[i] == "--json":
			jsonOut = true
		case os.Args[i] == "--sarif":
			sarifOut = true
		// --sarif-out keeps stdout for the human report and puts the SARIF in a file. --sarif alone
		// takes stdout, so a pipeline that redirects it to a file loses every line a developer reads
		// and the job shows only the gate's exit code.
		case os.Args[i] == "--sarif-out" && i+1 < len(os.Args):
			sarifOut, sarifPath = true, os.Args[i+1]
			i++
		case os.Args[i] == "--sbom":
			sbomOut = true
		default:
			fmt.Fprintf(os.Stderr, "synapse-cli: unknown or incomplete option %q\n", os.Args[i])
			os.Exit(2)
		}
	}
	switch failOn {
	case "critical", "high", "medium", "low", "info":
	default:
		fmt.Fprintf(os.Stderr, "synapse-cli: invalid --fail-on %q (want critical|high|medium|low|info)\n", failOn)
		os.Exit(2)
	}
	switch minConfidence {
	case "", "low", "medium", "high", "very_high":
	default:
		fmt.Fprintf(os.Stderr, "synapse-cli: invalid --min-confidence %q (want low|medium|high|very_high)\n", minConfidence)
		os.Exit(2)
	}
	if baseRef != "" && image {
		fmt.Fprintln(os.Stderr, "synapse-cli: --base scopes to new code in a local git repo; it cannot be combined with --image")
		os.Exit(2)
	}
	if priority == "" { // resolve the configured default here so an invalid env value gets this same exit-2 message
		priority = os.Getenv("SYNAPSE_DETECTION_PRIORITY")
	}
	if _, err := scauc.NormalizeScanOptions(scauc.ScanOptions{Mode: mode, DetectionPriority: priority}); err != nil {
		fmt.Fprintf(os.Stderr, "synapse-cli: %v (mode want full|vulnerabilities|licenses; detection-priority want comprehensive|precise)\n", err)
		os.Exit(2)
	}
	if push.enabled() {
		push.ci = ciContextFromEnv(push.ci, os.Getenv)
		baseRef = prBaseRef(baseRef, image, push.ci)
		// The two destinations have different requirements, so the checks belong to the destination
		// rather than to --server. A project analysis is a source-tree analysis carrying measures,
		// ratings and a code-quality report, none of which mean anything for an image, and it needs the
		// full mode to produce them. An engagement ingest is findings, which an image scan produces as
		// well as a source scan does, so refusing --image there left a pipeline that builds and scans an
		// image with no way to record anything at all.
		if push.pushesAnalysis() {
			if image {
				fmt.Fprintln(os.Stderr, "synapse-cli: --project records a project analysis and cannot be combined with --image; use --engagement to record an image scan's findings")
				os.Exit(2)
			}
			if mode != scauc.ScanModeFull {
				fmt.Fprintln(os.Stderr, "synapse-cli: --project records a full project analysis; --mode must be full")
				os.Exit(2)
			}
		}
	}
	if err := push.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "synapse-cli: %v\n", err)
		os.Exit(2)
	}
	// --json, --sbom and --sarif without a file each own stdout completely, so at most one of them may
	// be chosen rather than silently last-one-wins. --sarif-out writes a file and combines with either.
	if stdoutOwners(jsonOut, sbomOut, sarifOut, sarifPath) > 1 {
		fmt.Fprintln(os.Stderr, "synapse-cli: choose only one of --json, --sarif or --sbom; --sarif-out FILE combines with --json or --sbom")
		os.Exit(2)
	}
	if err := validatePlatformFlag(platform, image, jsonOut, sarifOut, sbomOut, push.sbom); err != nil {
		fmt.Fprintf(os.Stderr, "synapse-cli: %v\n", err)
		os.Exit(2)
	}
	scanOne := func(p string, pin ports.ImagePin) error {
		return run(os.Args[2], failOn, mode, priority, minConfidence, baseRef, baseExplicit, ignoreUnfixed, image, p, pin, offline, jsonOut, sarifOut, sarifPath, sbomOut, includeTest, verifySecrets, requireComplete, failOnUnknown, push)
	}
	var err error
	if platform == acquire.ImagePlatformAll {
		lister := acquire.New().WithMaxWorkspaceBytes(config.Load().MaxWorkspaceBytes)
		err = scanAllPlatforms(context.Background(), os.Stdout, os.Stderr, os.Args[2], lister.ImagePlatforms, func(pin ports.ImagePin) error {
			return scanOne("", pin)
		})
	} else {
		err = scanOne(platform, ports.ImagePin{})
	}
	if err != nil {
		fail(err)
	}
}

// syncAdvisories ingests a local OSV advisory dump into the owned advisory store. It requires a
// Postgres DSN: the owned store is durable reference data, so ingesting into an ephemeral in-memory store
// would do nothing. The database must already be migrated by synapse-migrate, then a DirFeed
// over the dump directory streams every parseable advisory into the store via the narrow AdvisoryWriter.
func syncAdvisories(args []string) error {
	if len(args) < 1 {
		return usageFailed("usage: synapse-cli sync-advisories <dir>|--remote|--remote-distros|--remote-secdb|--csaf <dir> (requires SYNAPSE_DB_DSN)")
	}
	if args[0] == "--oval" {
		if len(args) < 2 {
			return usageFailed("usage: synapse-cli sync-advisories --oval <dir>")
		}
		return fmt.Errorf("unsigned local OVAL cannot be imported into durable advisory storage; configure an API-managed OVAL source with a pinned OpenPGP key, trusted provider metadata, or the exact SUSE HTTPS-origin option")
	}
	cfg := config.Load()
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return usageFailed("%v", err)
	}
	if cfg.DBDSN == "" {
		return fmt.Errorf("SYNAPSE_DB_DSN is required: ingesting into an ephemeral in-memory store does nothing")
	}
	// Select the feed: --remote fetches the OSV bulk bucket; otherwise read a local OSV dump directory. Both
	// stream into the same Postgres-backed store via the same ingester. Each feed kind maps to a named bulk
	// source (osv/csaf/oval) so its advisories are MERGED with every other source that covers the same CVE
	// (union of affected ranges) instead of clobbering advisories.data (EPIC #860 D1.2).
	var feed ports.AdvisoryFeed
	var src, bulkAdapter, sourceKey, sourceName string
	switch {
	case args[0] == "--remote":
		feed = ownadvisory.NewRemoteFeed(cfg.OSVBulkURL, nil, nil) // default bucket + the covered app ecosystems
		src, bulkAdapter, sourceKey, sourceName = "OSV bulk bucket", "osv", "cli-osv-bulk", "CLI OSV bulk ingest"
	case args[0] == "--remote-distros":
		// OS-package advisories (Debian/Alpine) – large zips, fetched only on explicit request (Epic B).
		feed = ownadvisory.NewRemoteFeed(cfg.OSVBulkURL, ownadvisory.DistroBulkEcosystems, nil)
		src, bulkAdapter, sourceKey, sourceName = "OSV bulk bucket (distros)", "osv", "cli-osv-bulk", "CLI OSV bulk ingest"
	case args[0] == "--csaf":
		if len(args) < 2 {
			return usageFailed("usage: synapse-cli sync-advisories --csaf <dir>")
		}
		feed = ownadvisory.NewCSAFDirFeed(args[1])
		src, bulkAdapter, sourceKey, sourceName = "CSAF dir "+args[1], "csaf", "cli-csaf-bulk", "CLI CSAF bulk ingest"
	case args[0] == "--updateinfo":
		if len(args) < 2 {
			return usageFailed("usage: synapse-cli sync-advisories --updateinfo <dir>")
		}
		feed = ownadvisory.NewUpdateInfoDirFeed(args[1])
		src, bulkAdapter, sourceKey, sourceName = "updateinfo dir "+args[1], "oval", "cli-updateinfo-bulk", "CLI updateinfo bulk ingest"
	case args[0] == "--rocky":
		if len(args) < 2 {
			return usageFailed("usage: synapse-cli sync-advisories --rocky <dir>")
		}
		feed = ownadvisory.NewRockyOSVDirFeed(args[1])
		src, bulkAdapter, sourceKey, sourceName = "Rocky Apollo OSV dir "+args[1], "osv", "cli-rocky-bulk", "CLI Rocky OSV bulk ingest"
	case args[0] == "--secdb":
		if len(args) < 2 {
			return usageFailed("usage: synapse-cli sync-advisories --secdb <dir>")
		}
		feed = ownadvisory.NewSecdbDirFeed(args[1])
		src, bulkAdapter, sourceKey, sourceName = "apk secdb dir "+args[1], "osv", "cli-secdb-bulk", "CLI apk secdb bulk ingest"
	case args[0] == "--remote-secdb":
		// Alpine's own secdb, which is materially richer than the OSV mirror of it for the branches people
		// run: OSV carried 128 advisories for Alpine:v3.19 and a scan of alpine:3.19 matched 4 CVEs where
		// Trivy matched 10. The documents are tens of kilobytes each, so this is a fast sync.
		feed = ownadvisory.NewRemoteSecdbFeed(cfg.AlpineSecdbURL, nil)
		src, bulkAdapter, sourceKey, sourceName = "Alpine secdb", "osv", "cli-secdb-bulk", "CLI apk secdb bulk ingest"
	default:
		feed = ownadvisory.NewDirFeed(args[0])
		src, bulkAdapter, sourceKey, sourceName = args[0], "osv", "cli-osv-bulk", "CLI OSV bulk ingest"
	}
	ctx := context.Background()
	pool, err := postgres.Connect(ctx, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer pool.Close()
	if err := postgres.CheckMigrationsReady(ctx, pool); err != nil {
		return fmt.Errorf("database migrations are not current; run synapse-migrate: %w", err)
	}
	// Only the CSAF summary reports per-id outcomes; other feeds keep scalar totals.
	csafFeed, isCSAF := feed.(*ownadvisory.CSAFDirFeed)
	outcomes := newAdvisoryOutcomes(isCSAF)
	outcomes.sourceID = sourceKey
	onSkip := func(a advisory.Advisory, cause error, displaced *advisory.DisplacedObservation) {
		if displaced != nil {
			outcomes.markDisplaced(displaced)
		} else if errors.Is(cause, advisory.ErrUnstorableText) {
			outcomes.invalid++
		} else {
			outcomes.markSkipped()
			if outcomes.retrying {
				return // the first refusal was printed
			}
		}
		fmt.Fprintf(os.Stderr, "synapse-cli: %s\n", advisoryDisposition(a, cause))
	}
	writer, err := postgres.NewMaterializingAdvisoryWriter(ctx, pool, sourceKey, sourceName, bulkAdapter, onSkip)
	if err != nil {
		return fmt.Errorf("prepare bulk advisory source: %w", err)
	}
	if isCSAF {
		previous, err := writer.DocumentRecords(ctx)
		if err != nil {
			return fmt.Errorf("load CSAF document records: %w", err)
		}
		csafFeed.SetDocumentRecords(previous)
		csafFeed.OnInertWithRelease(func(ctx context.Context, id, document string, omittedAt time.Time) (bool, error) {
			applied, err := writer.RetractDocumentAt(ctx, id, document, omittedAt)
			if err == nil {
				outcomes.recordRetraction(id, document, applied)
			}
			return applied, err
		})
	}
	recorder := outcomeRecordingWriter{inner: writer, outcomes: outcomes}
	ingest, err := advisoryingest.NewService(feed, recorder)
	if err != nil {
		return err
	}
	stats, err := ingest.Ingest(ctx)
	if err != nil {
		return fmt.Errorf("ingest from %s: %s", printable(src), printable(err.Error())) // it can quote a document
	}
	if isCSAF {
		if err := recorder.retryRefused(ctx); err != nil {
			return fmt.Errorf("deliver conflicting advisories again: %s", printable(err.Error()))
		}
	}
	unassociated := isCSAF && !csafFeed.Coverage().Empty()
	fmt.Println(advisorySyncSummary(stats.Ingested-outcomes.skipped-outcomes.invalid, stats.Skipped+outcomes.invalid, outcomes.skipped, outcomes.displaced, unassociated, src))
	if isCSAF {
		writeCSAFDeliverySummary(os.Stdout, csafFeed.Delivery(), outcomes)
		if omitted := csafFeed.Delivery().Omitted; omitted > 0 {
			fmt.Printf("synapse-cli: removed %d pairs of document and advisory id, because a newer revision of the document no longer lists the id\n", omitted)
		}
		writeCSAFCoverageWarning(os.Stderr, csafFeed.Coverage())
	}
	return nil
}

// writeCSAFDeliverySummary separates what a CSAF import delivered from what the writer persisted. A revised
// advisory is delivered once per change and once per document, so deliveries and distinct input ids differ when the
// input carries several documents or revisions for an id. The writer may skip a conflicting delivery and continue, so
// an accepted contribution stays current until replaced, retracted or displaced. A
// second line counts the advisories whose last delivered revision was skipped.
func writeCSAFDeliverySummary(w io.Writer, delivery ownadvisory.CSAFDelivery, outcomes *advisoryOutcomes) {
	invalid := ""
	if outcomes.invalid > 0 {
		invalid = fmt.Sprintf(" and %d as invalid", outcomes.invalid)
	}
	_, _ = fmt.Fprintf(w, "synapse-cli: CSAF input delivered %d advisory records for %d distinct advisory ids; the writer persisted %d records and skipped %d as conflicting%s; an id keeps the packages of every document that describes it, each from the last revision the writer accepted unless it was later displaced\n",
		delivery.Delivered, delivery.DistinctIDs, outcomes.persisted, outcomes.skipped, invalid)
	keptEarlier, noneAccepted := outcomes.finalSkipped()
	if keptEarlier+noneAccepted == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "synapse-cli: the last delivered revision was skipped for %d pairs of document and advisory id: %d keep an earlier revision accepted in this run, %d have no earlier revision remaining current from this run\n",
		keptEarlier+noneAccepted, keptEarlier, noneAccepted)
}

// writeCSAFCoverageWarning prints one warning line per Red Hat platform stream (or package class) whose
// bindings a CSAF import read but could not associate, so an unresolved stream is visible instead of reading
// as a complete catalog. It prints nothing when every binding was associated.
func writeCSAFCoverageWarning(w io.Writer, coverage ownadvisory.CSAFCoverage) {
	if coverage.Empty() {
		return
	}
	total := strconv.Itoa(coverage.BindingCount())
	if coverage.Truncated() {
		// A capped entry or an omitted platform means the retained rows undercount the input.
		total = "at least " + total
	}
	_, _ = fmt.Fprintf(w, "synapse-cli: warning: %s Red Hat package bindings in the CSAF input were not associated with a package:\n", total)
	for _, entry := range coverage.Unresolved {
		count := strconv.Itoa(entry.Bindings)
		if entry.AtBound {
			count = "at least " + count
		}
		platform := entry.PlatformID
		if entry.PlatformCPE != "" {
			platform += " (" + entry.PlatformCPE + ")"
		}
		_, _ = fmt.Fprintf(w, "synapse-cli: warning:   %s: %s, %s bindings\n", printable(platform), entry.Reason, count)
	}
	if coverage.EntriesTruncated {
		_, _ = fmt.Fprintf(w, "synapse-cli: warning:   further platform entries were not itemised; their bindings are not in the total\n")
	}
}

// stderrAudit keeps scan actions attributable without a database
// – the entry is written to the CI log rather than persisted.
type stderrAudit struct{}

func (stderrAudit) Record(_ context.Context, e ports.AuditEntry) error {
	fmt.Fprintf(os.Stderr, "audit: actor=%s action=%s target=%s\n", e.Actor, e.Action, e.Target)
	return nil
}

var _ ports.AuditLogger = stderrAudit{}

// loadSynapseignore reads <dir>/.synapseignore (YAML) into a suppression ruleset. Missing file => empty
// ruleset, no error. Every entry is validated (a matcher, a reason, and a parseable expiry are required)
// so a malformed suppression fails the scan loudly rather than silently ignoring nothing — or worse,
// silently everything.
func loadSynapseignore(dir string) (suppression.Ruleset, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".synapseignore"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read .synapseignore: %w", err)
	}
	var doc struct {
		Suppress []struct {
			Rule    string `yaml:"rule"`
			Path    string `yaml:"path"`
			Reason  string `yaml:"reason"`
			Expires string `yaml:"expires"`
		} `yaml:"suppress"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse .synapseignore: %w", err)
	}
	rs := make(suppression.Ruleset, 0, len(doc.Suppress))
	for i, e := range doc.Suppress {
		expires, perr := time.Parse("2006-01-02", strings.TrimSpace(e.Expires))
		if perr != nil {
			return nil, fmt.Errorf(".synapseignore entry %d: expires %q must be YYYY-MM-DD", i+1, e.Expires)
		}
		r := suppression.Rule{RuleKey: strings.TrimSpace(e.Rule), Path: strings.TrimSpace(e.Path), Reason: e.Reason, Expires: expires}
		if verr := r.Validate(); verr != nil {
			return nil, fmt.Errorf(".synapseignore entry %d: %w", i+1, verr)
		}
		rs = append(rs, r)
	}
	return rs, nil
}

// applySuppressions drops findings matched by an active .synapseignore rule and returns the kept set plus
// the count suppressed. Non-line findings still match by rule key / advisory id. advisoryIDs maps a finding's
// dedup key to every id its advisory goes by (vulnerability.MatchIDsByDedupKey), so a rule naming a CVE
// still matches a finding reported under the GHSA that aliases it; nil matches the reported id only.
func applySuppressions(findings []finding.Finding, rs suppression.Ruleset, advisoryIDs map[string][]string, now time.Time) ([]finding.Finding, int) {
	if len(rs) == 0 {
		return findings, 0
	}
	kept := make([]finding.Finding, 0, len(findings))
	suppressed := 0
	for _, f := range findings {
		file, _, _ := findingFileLine(f)
		keys := append([]string{f.RuleKey, f.AdvisoryID}, advisoryIDs[f.DedupKey]...)
		if _, ok := rs.Suppress(keys, file, now); ok {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}

func confidenceRank(c string) int {
	switch c {
	case "very_high":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0 // unset / unknown
	}
}

// filterByConfidence drops findings whose confidence is below min. A finding with no confidence (SAST /
// misconfig do not carry one) is kept — --min-confidence targets the confidence-bearing SCA/secret
// findings, not a blanket drop of everything unscored.
func filterByConfidence(findings []finding.Finding, min string) []finding.Finding {
	threshold := confidenceRank(min)
	out := make([]finding.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Confidence != "" && confidenceRank(f.Confidence) < threshold {
			continue
		}
		out = append(out, f)
	}
	return out
}

// scopeToNewCode keeps only line-anchored findings (SAST/secret/misconfig) that fall on a line changed
// vs the base ref, so a scan of a repo with a backlog can gate a pipeline on what THIS change introduced.
// Findings that are NOT line-attributable (SCA vulnerabilities, licenses) are KEPT: dropping them would
// falsely report clean when a change adds a vulnerable dependency. Baseline those via .synapseignore.
func scopeToNewCode(findings []finding.Finding, changed gitdiff.ChangedLines) []finding.Finding {
	out := make([]finding.Finding, 0, len(findings))
	for _, f := range findings {
		file, line, ok := findingFileLine(f)
		if !ok {
			out = append(out, f)
			continue
		}
		if changed.Has(file, line) {
			out = append(out, f)
		}
	}
	return out
}

// selectSBOMGenerator builds the CLI's SBOM producer. The kind decision (including empty → the owned
// default) is single-sourced in scacompose.ResolveSBOMProducerKind so the CLI, the server, and the SBOM
// cross-check can never disagree on what an empty SYNAPSE_SBOM_PRODUCER means.
func selectSBOMGenerator(cfg config.Config) (ports.SBOMGenerator, error) {
	kind, err := scacompose.ResolveSBOMProducerKind(cfg)
	if err != nil {
		return nil, err
	}
	if kind == scacompose.SBOMProducerSyft {
		return syft.New(cfg.SyftBin), nil
	}
	// A CI runner has neither ~/.m2 nor mvn, so without POM fetching a Spring project's transitive tree
	// resolves to almost nothing. --offline leaves the fetcher nil, which the flag already promises for every
	// registry resolver.
	opts := ownsbom.RegistryOptions{}
	if !cfg.Offline {
		opts.MavenPOMFetcher = ownsbom.NewHTTPPOMFetcher(ownsbom.DefaultPOMCacheDir())
	}
	reg, rerr := ownsbom.DefaultRegistryWith(opts)
	if rerr != nil {
		return nil, fmt.Errorf("build ownsbom SBOM producer: %w", rerr)
	}
	return reg, nil
}

func run(path string, failOn shared.Severity, mode, priority, minConfidence, baseRef string, baseExplicit, ignoreUnfixed, image bool, platform string, pin ports.ImagePin, offline, jsonOut, sarifOut bool, sarifPath string, sbomOut, includeTest, verifySecrets, requireComplete, failOnUnknown bool, push pushTarget) error {
	// An image target is an OCI reference (acquired in-process into an OCI layout); a local
	// target is a filesystem path that must be absolute for the scope check.
	target := strings.TrimSpace(path)
	if !image {
		abs, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("resolve path: %w", err)
		}
		target = abs
	}
	// The gated Scan + its persistence require a tenant in context (RLS / WithTenant). This CLI is the
	// single-tenant dogfood path, so bind the default tenant, same as the other CLI commands.
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	cfg := config.Load()
	// A malformed typed setting and an out-of-range finding budget are invalid invocations (exit 2).
	// Check both before the database, network or target is touched, so a failure there cannot turn a
	// misconfiguration into exit 3. Image mode skips source SAST, so the budget does not apply to it.
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return usageFailed("%v", err)
	}
	if cfg.SASTEnabled && !image {
		if err := cfg.ValidateSASTFindingBudget(); err != nil {
			return usageFailed("%v", err)
		}
	}
	if verifySecrets { // --verify-secrets opts this run into active secret verification (default-off)
		cfg.SecretVerifyEnabled = true
	}
	if offline && cfg.SecretVerifyEnabled {
		// --offline is a no-network-egress contract; active verification makes outbound provider calls with
		// the raw secret. Offline wins: disable verification (and say so if it was explicitly requested).
		if verifySecrets {
			fmt.Fprintln(os.Stderr, "synapse-cli: --offline disables active secret verification (no network egress); ignoring --verify-secrets")
		}
		cfg.SecretVerifyEnabled = false
	}
	if err := cfg.ValidateSecretVerification(); err != nil {
		return fmt.Errorf("active secret verification configuration: %w", err)
	}
	if priority == "" { // the --detection-priority flag falls back to the configured default
		priority = cfg.DetectionPriority
	}
	clock := idgen.SystemClock{}
	ids := idgen.RandomID{}

	engRepo := memory.NewEngagementRepository()
	prov := ports.Provenance{
		ToolVersions: map[string]string{
			"go-enry": buildinfo.Module("github.com/go-enry/go-enry/v2"),
			"synapse": buildinfo.App(),
		},
	}
	// One policy decides every network-capable part of this scan, so --offline cannot mean "offline
	// except the resolvers" again.
	egress := newScanEgress(cfg, offline, os.LookupEnv)
	// Detection sources are config-driven (SYNAPSE_DETECTION_SOURCES), resolved through the SAME helper
	// the server uses so the posture is identical across binaries. The default is live OSV (when the egress
	// policy allows it) plus the owned advisory store, which is the primary source; Grype is NOT in the
	// default and joins only when an operator lists it explicitly
	// (SYNAPSE_DETECTION_SOURCES=osv,grype,advisory-store) as a distro cross-check.
	// --mode licenses matches nothing, so it builds no source and needs no advisory database.
	detectionSources, detErr := resolveCLIDetectionSources(ctx, cfg, mode, egress.OSV, defaultDetectionDeps())
	if detErr != nil {
		return detErr
	}
	if egress.OSV && modeMatchesVulnerabilities(mode) {
		prov.VulnDBSource = "osv.dev"
	}
	if egress.offline() {
		// Make the reduced-coverage mode visible: the operator chose lower recall for no egress. Leaving
		// VulnDBSource empty keeps the evidence snapshot from claiming osv.dev was queried when it wasn't
		// (each source's DB version is recorded separately as evidence).
		fmt.Fprintln(os.Stderr, "synapse-cli: offline mode – no network egress: live OSV, the npm/composer/poetry/bundler/maven/gradle resolvers, KEV/EPSS, online NVD, deps.dev + PyPI license metadata and AI triage are all disabled; detecting with the offline sources only")
	}
	// KEV + EPSS and the deps.dev/PyPI license metadata are HTTP feeds. Offline drops the risk enricher
	// entirely (the service nil-checks it) and keeps only the local OS-metadata license enricher.
	var riskEnricher ports.RiskEnricher
	licenseEnrichers := []ports.LicenseEnricher{licensemeta.NewOSMetadata()}
	if egress.RiskFeeds {
		riskEnricher = risk.New(cfg.KEVURL, cfg.EPSSURL, nil)
	}
	if egress.LicenseMetadata {
		licenseEnrichers = append(licenseEnrichers, licensemeta.New(cfg.DepsDevURL, nil), licensemeta.NewPyPI("", nil))
	}
	// SBOM producer: the owned pure-Go parsers by default (SYNAPSE_SBOM_PRODUCER=ownsbom or empty) or the
	// pinned Syft binary (SYNAPSE_SBOM_PRODUCER=syft), mirroring the server so the first-party engine is the
	// default from the CLI too, not just synapse-api.
	producerKind, pkErr := scacompose.ResolveSBOMProducerKind(cfg)
	if pkErr != nil {
		return pkErr
	}
	sbomGen, sberr := selectSBOMGenerator(cfg)
	if sberr != nil {
		return sberr
	}
	if producerKind == scacompose.SBOMProducerOwned {
		fmt.Fprintln(os.Stderr, "synapse-cli: SBOM producer = ownsbom (owned pure-Go parsers; no third-party SBOM scanner)")
		// The owned producer walks a filesystem and cannot catalog a packed image layout, so an image scan
		// with rootfs materialization off would find no components and silently report zero vulnerabilities.
		if image && !cfg.ImageRootFSEnabled {
			fmt.Fprintln(os.Stderr, "synapse-cli: WARNING image target with SYNAPSE_IMAGE_ROOTFS_ENABLED=false under the owned producer will find NO components; enable rootfs materialization (default) or set SYNAPSE_SBOM_PRODUCER=syft")
		}
	}
	sca := scauc.NewService(
		engRepo, memory.NewFindingRepository(), memory.NewScanRepository(), nil, nil, nil, nil, nil, prov, clock, stderrAudit{},
		shared.Severity(cfg.FindingMinSeverity), cfg.ScanTimeout, acquire.New().WithMaxWorkspaceBytes(cfg.MaxWorkspaceBytes).WithImageRootFS(cfg.ImageRootFSEnabled).WithComparisonDepth(cfg.ProjectGitComparisonDepth),
		enry.New(), sbomGen,
		detectionSources,
		riskEnricher, license.New(), licensemeta.NewChain(licenseEnrichers...),
	)
	if cfg.SLAEnabled {
		slaService, slaErr := slauc.NewService(memory.NewSLAStore(), clock, ids)
		if slaErr != nil {
			return fmt.Errorf("configure remediation SLA: %w", slaErr)
		}
		sca.SetSLAAssessor(slaService)
	}
	sca.SetProjectAnalysisCompletionTimeout(cfg.ProjectAnalysisCompletionTimeout)
	sca.SetProjectComparisonSource(&gitdiff.ComparisonSource{})
	// A pushed analysis runs the checks a server analysis runs. A missing synapse-ast is recorded as such.
	astProvider := ast.New(cfg.ASTBin)
	sca.SetCodeQuality(codequality.New(
		codeanalysis.New(),
		codequality.WithDuplication(duplication.New(0)),
		codequality.WithInventory(codeinventory.New()),
		codequality.WithCoupling(coupling.New(jsimports.New())),
		codequality.WithComplexityMetricsOnly(astProvider),
		codequality.WithStructuralAnalyzer(astProvider),
		codequality.WithBugs(astProvider),
		codequality.WithGitHistory(githistory.New(), cfg.ProjectGitComparisonDepth),
	))
	sca.SetGateDecoder(qualityprofile.LoadGateBytes)
	sca.SetSBOMEnricher(manifest.New())
	sca.SetArtifactCataloger(msi.New())           // recover Windows Installer (.msi) product identity into the SBOM
	sca.SetMavenCoordResolver(mavencoord.New())   // recover real Maven coords from JAR pom.properties (offline) before license lookup
	sca.SetJarChecksumResolver(jarchecksum.New()) // capture JAR artifact SHA-1 from the workspace (Syft omits it from CycloneDX)
	// SHA-1 coordinate recovery for shaded/metadata-less JARs: offline trivy-java-db index
	// (SYNAPSE_JARHASH_DB_PATH) first, online Maven Central (SYNAPSE_JARHASH_ONLINE_ENABLED) as fallback.
	var jhResolvers []ports.JarHashResolver
	if cfg.JarHashDBPath != "" {
		if off, err := jarhash.NewOffline(cfg.JarHashDBPath); err != nil {
			fmt.Fprintf(os.Stderr, "synapse-cli: JAR SHA-1 offline DB %q not usable: %v\n", cfg.JarHashDBPath, err)
		} else {
			jhResolvers = append(jhResolvers, off)
			fmt.Fprintf(os.Stderr, "synapse-cli: JAR SHA-1 OFFLINE index ON (%s)\n", cfg.JarHashDBPath)
		}
	}
	if egress.JarHashOnline {
		jhResolvers = append(jhResolvers, jarhash.New(cfg.JarHashBaseURL, nil))
		fmt.Fprintln(os.Stderr, "synapse-cli: JAR SHA-1 ONLINE Maven Central ON (fallback after offline)")
	}
	if len(jhResolvers) > 0 {
		sca.SetJarHashResolver(jarhash.NewChain(jhResolvers...))
	}
	// Maven full-tree resolution (`mvn dependency:list`) – resolves managed versions + transitive deps a
	// from-source pom scan can't, so a Maven project is handled straight from pom.xml (no manual build).
	// The CLI dogfoods a TRUSTED local project, so this is ON BY DEFAULT; set
	// SYNAPSE_MAVEN_RESOLVE_ENABLED=false to opt out. Best-effort: a missing mvn / non-Maven target / error
	// is a no-op (falls back to the pom-only result + the INCOMPLETE warning). Runs mvn directly.
	// Maven full-tree resolution runs `mvn` UNSANDBOXED, which evaluates the project's POM/plugin config
	// (arbitrary code via build extensions/plugins) on the host. It is therefore OPT-IN even for the CLI —
	// default-on would contradict "safe by construction" and is dangerous on a shared/multi-tenant CI
	// runner. Enable with SYNAPSE_MAVEN_RESOLVE_ENABLED=true. Best-effort when on.
	if egress.MavenResolve {
		sca.SetMavenResolver(mavenresolve.New(cfg.MvnBin).WithRepoHosts(cfg.MavenRepoHosts).WithLocalRepo(cfg.MavenLocalRepo))
		fmt.Fprintln(os.Stderr, "synapse-cli: Maven resolver ON – runs `mvn` UNSANDBOXED over the project if it has a pom.xml (opt-in via SYNAPSE_MAVEN_RESOLVE_ENABLED)")
	}
	// Gradle full-tree resolution EXECUTES build.gradle (arbitrary Groovy/Kotlin) — even higher-risk than
	// mvn — so it is likewise OPT-IN (SYNAPSE_GRADLE_RESOLVE_ENABLED=true), never default-on.
	if egress.GradleResolve {
		sca.SetGradleResolver(gradleresolve.New(cfg.GradleBin).WithRepoHosts(cfg.MavenRepoHosts).WithGradleHome(cfg.GradleHome))
		fmt.Fprintln(os.Stderr, "synapse-cli: Gradle resolver ON – runs `gradle` UNSANDBOXED over the project if it has a build.gradle, which executes the build script (opt-in via SYNAPSE_GRADLE_RESOLVE_ENABLED)")
	}
	// npm resolution for a lockfile-less package.json – same default-on-for-CLI model (trusted local).
	// Opt out with SYNAPSE_NPM_RESOLVE_ENABLED=false. Best-effort; --ignore-scripts so no project code runs.
	if egress.NPMResolve {
		sca.SetNPMResolver(npmresolve.New(cfg.NPMBin).WithRegistryHosts(cfg.NPMRegistryHosts))
		fmt.Fprintln(os.Stderr, "synapse-cli: npm resolver ON – runs `npm install --package-lock-only --ignore-scripts` over a COPY of a lockfile-less package.json to pin versions (no project scripts run; set SYNAPSE_NPM_RESOLVE_ENABLED=false to disable)")
	}
	// Lockfile-less manifest resolvers (composer.json / Gemfile / pyproject.toml) – default-on for the CLI
	// (trusted local). Each runs its ecosystem tool in lock-only, no-scripts mode over a COPY. Best-effort.
	if egress.ManifestResolve {
		// composer + poetry only: each runs lock-only, --no-scripts over a COPY, so no project code runs.
		binOf := map[string]string{"composer": cfg.ComposerBin, "poetry": cfg.PoetryBin}
		for _, eco := range []string{"composer", "poetry"} {
			sca.AddManifestResolver(manifestresolve.New(eco, binOf[eco]).WithRegistryHosts(cfg.ManifestRegistryHosts))
		}
		fmt.Fprintln(os.Stderr, "synapse-cli: manifest resolvers ON – composer/poetry resolve a lockfile-less composer.json/pyproject.toml over a COPY in lock-only, no-scripts mode (inert manifests; no project code runs)")
	}
	// Bundler (gem) is split out and OPT-IN: `bundle lock` EVALUATES the Gemfile as Ruby, so it runs the
	// project's manifest code UNSANDBOXED — unlike the inert composer/poetry/npm resolvers it is NOT
	// default-on. Enable with SYNAPSE_BUNDLER_RESOLVE_ENABLED=true.
	if egress.BundlerResolve {
		sca.AddManifestResolver(manifestresolve.New("gem", cfg.BundleBin).WithRegistryHosts(cfg.ManifestRegistryHosts))
		fmt.Fprintln(os.Stderr, "synapse-cli: Bundler resolver ON – `bundle lock` EVALUATES a lockfile-less Gemfile as Ruby (runs project code UNSANDBOXED); opt-in via SYNAPSE_BUNDLER_RESOLVE_ENABLED")
	}
	// JVM reachability parses target bytecode in-process, so both CLI and server require explicit opt-in.
	if cfg.JVMReachabilityEnabled {
		sca.SetJVMReachability(jvmreach.New())
	}
	sca.SetSourceEngineSelection(cfg.SASTEnabled && !image, cfg.SecretScanEnabled, cfg.MisconfigEnabled)
	// Semantic taint is an API and worker capability. Its witnesses are gated judgments minted through the
	// propose-verify-confirm lifecycle, which needs the judgment store this process does not have, and
	// pattern evidence is not a substitute for semantic proof. Record the selection with Supported=false so
	// the engine outcome states that this entry point does not run it, rather than reporting it as an engine
	// nobody asked for, and say so once on stderr when the operator selected one.
	sca.SetTaintSelection(scauc.TaintSelection{
		Supported:  false,
		Go:         cfg.TaintEnabled,
		Python:     cfg.PythonTaintEnabled,
		JavaScript: cfg.JsTaintEnabled,
		Java:       cfg.JavaTaintEnabled,
	})
	if modeMatchesVulnerabilities(mode) {
		if selected := selectedSemanticEngines(cfg); len(selected) > 0 {
			fmt.Fprintf(os.Stderr, "synapse-cli: %s selected but NOT run here - semantic taint mints gated judgments and runs in synapse-api/synapse-worker; this scan reports those engines as not applicable\n",
				strings.Join(selected, ", "))
		}
	}
	// The diff is read before the scan, so static analysis can look at the changed lines separately.
	var changed gitdiff.ChangedLines
	if baseRef != "" {
		var derr error
		changed, derr = gitdiff.Changed(ctx, target, baseRef)
		if derr != nil {
			// An explicit --base that cannot be diffed is a user error and fails the scan. An
			// auto-derived pull-request base (origin/<target>) is often unfetched on a shallow CI
			// checkout, so degrade: warn and skip new-code scoping rather than fail the run — the
			// server re-bases the New Code against the target branch on its own.
			if baseExplicit {
				return fmt.Errorf("new-code diff vs %q: %w", baseRef, derr)
			}
			changed = nil
			fmt.Fprintf(os.Stderr, "synapse-cli: new-code base %s is not available (%v); scanning without new-code scoping\n", baseRef, derr)
		}
	}
	var newCode *newCodeSAST
	if cfg.SASTEnabled && !image {
		analyzer, err := sastAnalyzer(cfg)
		if err != nil {
			return err
		}
		if changed != nil {
			newCode = &newCodeSAST{Analyzer: analyzer, scope: newCodeSASTScope{changed: changed}}
			sca.SetSASTAnalyzer(newCode)
		} else {
			sca.SetSASTAnalyzer(analyzer) // deterministic pattern-SAST (CI-friendly)
		}
	} else if modeMatchesVulnerabilities(mode) && cfg.SASTEnabled && image {
		// Source SAST over an assembled image rootfs is low-value (compiled artifacts, vendored trees)
		// and scans the whole filesystem, which times out on large images. Scan SAST at the SOURCE repo.
		fmt.Fprintln(os.Stderr, "synapse-cli: image mode – source SAST skipped (run SAST at source; image scan covers SCA/OS-CVE + secret + misconfig)")
	}
	if cfg.SecretScanEnabled {
		sca.SetSecretScanner(secretscan.New().WithOwnCheckout()) // deterministic, redacted secret scan (CI-friendly)
		sca.SetIncludeTestSecrets(includeTest)                   // by default suppress test/fixture/docs/detector-pattern secrets (fake creds)
		sca.SetSecretHistoryEnabled(cfg.SecretHistoryEnabled)    // opt-in: also scan git history for committed-then-removed secrets
		if cfg.SecretVerifyEnabled {
			// --verify-secrets (D6.3): confirm each detected credential is live via one read-only provider
			// call. Sends the raw secret to its issuing provider over the network; opt-in, rate-limited, and
			// the secret is never logged. Only run this against credentials you are authorized to test.
			verifier, err := secretverify.NewWithVault(float64(cfg.SecretVerifyRPS), cfg.SecretVerifyVaultAddr)
			if err != nil {
				return fmt.Errorf("configure active secret verification: %w", err)
			}
			sca.SetSecretVerifier(verifier)
			fmt.Fprintln(os.Stderr, "synapse-cli: active secret verification ENABLED (--verify-secrets); detected credentials are sent to their issuing provider to confirm they are live")
		}
	}
	if cfg.MisconfigEnabled {
		// Trusted-local model (like the CLI's maven/gradle resolvers): render Helm charts via a direct
		// `helm template` exec. It runs the chart's templates on the host, so use it only on a project you trust.
		sca.SetMisconfigScanner(misconfig.New().WithHelmDirect().WithKustomizeDirect()) // deterministic IaC/config misconfig scan (CI-friendly)
	}
	if cfg.ImageRootFSEnabled {
		sca.SetOSPackageCataloger(ospkg.New())         // owned dpkg/apk cataloging from the materialized image rootfs
		sca.SetInstalledPackageCataloger(bincat.New()) // owned Go-binary + Python dist-info cataloging from the rootfs
	}
	if cfg.SuppressionEnabled {
		sca.SetSuppressionLoader(ignorefile.New()) // repo-committed .synapseignore accepted-risk policy (CI-friendly)
	}
	if cfg.VEXEnabled {
		sca.SetVEXLoader(vexfile.New()) // in-repo OpenVEX (.synapse.vex.json) accepted-risk assertions (CI-friendly)
	}
	if cfg.ComplianceEnabled {
		sca.SetComplianceEnabled(true) // attach the AppSec-baseline benchmark (per-control PASS/FAIL)
	}
	if cfg.GoModGraphEnabled {
		// Transitive pkg:golang edges via `go mod graph` (reads go.mod only, never compiles; GOPROXY=off +
		// GOTOOLCHAIN=local). Runs unsandboxed here, matching the CLI's trusted-local model for its other
		// resolvers; best-effort (a non-Go target / no module cache adds no edges, never fails the scan).
		sca.SetGraphResolver(gomodgraph.New(cfg.GoBin))
	}
	sca.SetDBMaxAgeDays(cfg.DBMaxAgeDays)   // warn on stale reference DBs (KEV/EPSS/vuln-DB); 0 disables
	sca.SetStrictSources(cfg.StrictSources) // fail-closed on a source error; default degrades (skip + warn)
	if cfg.ScanCacheEnabled {
		if dir := cfg.ResolveScanCacheDir(); dir != "" {
			sca.SetSBOMCache(sbomcache.New(dir)) // content+version-addressed generated-SBOM cache (CI-friendly)
		}
	}
	// JAR-embedded licenses + workspace LICENSE files for every ecosystem.
	sca.SetLicenseFileResolver(licensefile.NewChain(jarlicense.New(), licensefile.New()))
	// Backfill CVSS. Prefer a LOCAL NVD CVSS DB (offline: no network, no rate limit, fills EVERY
	// missing CVSS — the airgapped path and the way to give large dependency trees real CVSS scores)
	// when SYNAPSE_NVD_CVSS_DB points to a DB built by `synapse-cli build-cvss-db`; otherwise fall
	// back to the online NVD enricher (rate-limited, best-effort, unknown-severity only).
	if p := strings.TrimSpace(os.Getenv("SYNAPSE_NVD_CVSS_DB")); p != "" {
		if oe, oerr := nvd.LoadOffline(p); oerr != nil {
			fmt.Fprintf(os.Stderr, "synapse-cli: NVD offline CVSS DB %q not usable (%v)\n", p, oerr)
			if egress.NVDSeverity {
				fmt.Fprintln(os.Stderr, "synapse-cli: falling back to online NVD")
				sca.SetSeverityEnricher(nvd.New(cfg.NVDAPIURL, cfg.NVDAPIKey, nil).WithBudget(cfg.NVDBudget))
			}
		} else {
			sca.SetSeverityEnricher(oe)
			fmt.Fprintf(os.Stderr, "synapse-cli: NVD offline CVSS DB ON (%d CVEs) – backfills missing CVSS locally, no network/rate-limit\n", oe.Size())
		}
	} else if egress.NVDSeverity {
		sca.SetSeverityEnricher(nvd.New(cfg.NVDAPIURL, cfg.NVDAPIKey, nil).WithBudget(cfg.NVDBudget))
	}
	// --ignore-unfixed (or SYNAPSE_IGNORE_UNFIXED) drops vulns with no upstream fix – the
	// classic distro-noise reducer for OS-package scans (matches Trivy's --ignore-unfixed).
	sca.SetIgnoreUnfixed(ignoreUnfixed || cfg.IgnoreUnfixed)

	// AI false-positive triage (opt-in). Inject an LLM critic the scan pipeline runs over the remaining
	// production-scope first-party source findings. A refutation is advisory unless a distinct verifier
	// agrees and the deterministic human-review floor allows a gate exemption. High/critical, secrets,
	// and dangerous CWEs always keep gating. Findings are never deleted. Skipped for image targets.
	if egress.AITriage && cfg.FPTriageEnabled && strings.TrimSpace(cfg.FPTriageModel) != "" && !image {
		sca.SetFPTriageMode(cfg.FPTriageMode)
		sca.SetFPTriageMaxFindings(cfg.FPTriageMaxFindings)
		sca.SetFPTriageIndependence(cfg.FPTriageIndependence)
		sca.SetFPTriageAlertPolicy(cfg.FPTriageAlertMinSamples, cfg.FPTriageDisagreeBaseBPS,
			cfg.FPTriageExemptBaseBPS, cfg.FPTriageParseFailBaseBPS, cfg.FPTriageAlertDeltaBPS)
		if llm, lerr := openai.New(cfg.LLMBaseURL, cfg.LLMAPIKey, cfg.FPTriageModel, cfg.LLMTimeout); lerr != nil {
			fmt.Fprintf(os.Stderr, "synapse-cli: AI false-positive triage disabled: %v\n", lerr)
		} else {
			coord := fptriage.NewWithIdentity(llm, cfg.FPTriageProvider, cfg.FPTriageModel).
				WithConcurrency(cfg.FPTriageConcurrency).
				WithOperationalPolicy(ports.FPTriageOperationalPolicy{
					MaxTokens: cfg.FPTriageMaxTokens, MaxCostMicroUSD: cfg.FPTriageMaxCostMicroUSD,
					ProposerInputMicroUSDPerMillion:  cfg.FPTriageProposerInputRate,
					ProposerOutputMicroUSDPerMillion: cfg.FPTriageProposerOutputRate,
					VerifierInputMicroUSDPerMillion:  cfg.FPTriageVerifierInputRate,
					VerifierOutputMicroUSDPerMillion: cfg.FPTriageVerifierOutputRate,
					CircuitFailureThreshold:          cfg.FPTriageCircuitFailures, CircuitCooldown: cfg.FPTriageCircuitCooldown,
				})
			if strings.TrimSpace(cfg.VerifierModel) != "" {
				if !agent.IndependentLLMs(cfg.FPTriageProvider, cfg.FPTriageModel, cfg.VerifierProvider, cfg.VerifierModel, cfg.FPTriageIndependence) {
					fmt.Fprintf(os.Stderr, "synapse-cli: verifier %q/%q does not satisfy %q independence from proposer %q/%q; AI triage remains advisory-only\n",
						cfg.VerifierProvider, cfg.VerifierModel, cfg.FPTriageIndependence, cfg.FPTriageProvider, cfg.FPTriageModel)
				} else if vllm, verr := openai.New(cfg.VerifierBaseURL, cfg.VerifierAPIKey, cfg.VerifierModel, cfg.LLMTimeout); verr == nil {
					coord.WithIndependentVerifier(vllm, cfg.VerifierProvider, cfg.VerifierModel, ports.AIIndependencePolicy(cfg.FPTriageIndependence))
				} else {
					fmt.Fprintf(os.Stderr, "synapse-cli: verifier model %q unavailable; AI triage remains advisory-only: %v\n", cfg.VerifierModel, verr)
				}
			}
			sca.SetFPTriage(fptriage.NewTriager(coord, func(root string) ports.SourceSnippetReader {
				return sourcesnippet.Reader{Root: root}
			}))
		}
	}

	// Ephemeral engagement covering the target so the real (gated) Scan path runs.
	eng, err := engagement.New(ids.NewID(), shared.DefaultTenant, "synapse-cli dogfood", "", clock.Now())
	if err != nil {
		return fmt.Errorf("build ephemeral engagement: %w", err)
	}
	scopeKind, acqKind := engagement.TargetRepo, ports.TargetLocal
	if image {
		scopeKind, acqKind = engagement.TargetImage, ports.TargetImage
	}
	eng.Scope.InScope = []engagement.Target{{Kind: scopeKind, Value: target}}
	if err := engRepo.Create(ctx, eng); err != nil {
		return fmt.Errorf("register ephemeral engagement: %w", err)
	}

	// For an image scan the workspace is the materialized image, which does not carry the CI repo's
	// accepted-risk policy (.synapseignore / OpenVEX). Read that policy from the invocation CWD (the
	// checked-out repo) instead. Source scans leave PolicyDir empty (policy travels with the scanned tree).
	policyDir := ""
	if image {
		if cwd, werr := os.Getwd(); werr == nil {
			policyDir = cwd
		}
	}
	scanOpts := scauc.ScanOptions{Mode: mode, DetectionPriority: priority, PolicyDir: policyDir}
	if push.pushesAnalysis() {
		// The server's own project analysis runs with these set, and the recorder builds measures,
		// ratings and hotspots from the code-quality report they produce. Without them a pushed
		// analysis would carry security findings and nothing else.
		scanOpts.CodeQuality, scanOpts.ProjectAnalysis = true, true
		if path := strings.TrimSpace(push.coverage); path != "" {
			report, _, cerr := coverage.ParseWithOptions(path, coverage.Options{GoModulePath: goModulePath(target)})
			if cerr != nil {
				return fmt.Errorf("read coverage report: %w", cerr)
			}
			scanOpts.LineCoverage = &report
		}
	}
	res, err := sca.ScanWithOptions(ctx, "synapse-cli", eng.ID, ports.AcquireRequest{Kind: acqKind, Value: target, Platform: platform, ImagePin: pin}, scanOpts)
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	scanFindings := len(res.Findings)
	filters := resultFilters{FindingsBefore: scanFindings, MinConfidence: minConfidence}
	if minConfidence != "" {
		res.Findings = filterByConfidence(res.Findings, minConfidence)
		filters.BelowMinConfidence = scanFindings - len(res.Findings)
	}
	// A Project analysis describes the whole Project. A pull-request base the CLI found by itself therefore
	// scopes only the local report and gates, and the full findings are recorded. An explicit --base limits
	// what is recorded too, and the result says so.
	var recordedFindings []finding.Finding
	var recordedChanges []projectanalysis.FileChange
	changedLinesOnly := false
	if changed != nil {
		before := len(res.Findings)
		if baseExplicit {
			changedLinesOnly = true
		} else {
			recordedFindings, recordedChanges = slices.Clone(res.Findings), changed.FileChanges()
		}
		res.Findings = scopeToNewCode(res.Findings, changed)
		filters.Base, filters.OutsideChangedLines = baseRef, before-len(res.Findings)
		fmt.Fprintf(os.Stderr, "synapse-cli: scoped to new code vs %s (%d of %d findings on changed lines; dependency/license findings kept)\n", baseRef, len(res.Findings), before)
		if newCode != nil && !newCode.changedLinesChecked && sastRequired(res) {
			filters.ChangedLinesIncomplete = true
			fmt.Fprintf(os.Stderr, "synapse-cli: WARNING %s\n", changedLinesIncompleteNote)
		}
	}
	if !image { // .synapseignore lives in the repo; not applicable to an image reference
		ignoreRules, ierr := loadSynapseignore(target)
		if ierr != nil {
			return ierr
		}
		now := time.Now()
		matchIDs := vulnerability.MatchIDsByDedupKey(res.Vulnerabilities)
		res.Findings, filters.Synapseignore = applySuppressions(res.Findings, ignoreRules, matchIDs, now)
		if recordedFindings != nil {
			recordedFindings, _ = applySuppressions(recordedFindings, ignoreRules, matchIDs, now)
		}
		if filters.Synapseignore > 0 {
			fmt.Fprintf(os.Stderr, "synapse-cli: .synapseignore suppressed %d finding(s)\n", filters.Synapseignore)
		}
		for _, e := range ignoreRules.Expired(now) {
			fmt.Fprintf(os.Stderr, "synapse-cli: WARNING .synapseignore suppression expired %s (rule=%q path=%q) — its findings are NOT suppressed; renew or remove it\n", e.Expires.Format("2006-01-02"), e.RuleKey, e.Path)
		}
	}

	filters.FindingsReported = len(res.Findings)
	markComplianceScope(res, scanFindings)

	// Report advisory opinions separately from the smaller policy-authorized gate-exempt set.
	fpSuspect := res.SuspectedFPKeys()
	fpGateExempt := res.AIGateExemptKeys()
	// The --fail-on decision is computed before any output, so the notices, the --json and SARIF results
	// and the exit code report the same counts.
	findingGateResult := evaluateFindingGate(res, failOn, failOnUnknown, includeTest, fpGateExempt)
	fpGateExemptions := res.AIGateExemptions()
	fpWouldExempt := res.AIWouldGateExemptKeys()
	fpReview := res.AIReviewRequiredKeys()
	if budget := res.AITriageBudget; budget != nil {
		mode := "advisory-only"
		for _, critique := range res.AITriage {
			if critique.VerifierModel != "" {
				mode = "verified by " + critique.VerifierModel
				break
			}
		}
		fmt.Fprintf(os.Stderr, "synapse-cli: AI false-positive triage (%s, %s, rollout=%s): eligible %d, attempted %d, skipped-budget %d, completed %d, suspected %d, would-exempt %d, gate-exempt %d, human-review %d\n",
			cfg.FPTriageModel, mode, cfg.FPTriageMode, budget.EligibleFindings, budget.AttemptedFindings, budget.SkippedFindings, len(res.AITriage), len(fpSuspect), len(fpWouldExempt), len(fpGateExempt), len(fpReview))
	}

	status := pushStatusWriter(jsonOut, sbomOut, sarifOut, sarifPath)

	buildSARIF := func() ([]byte, error) {
		// SARIF 2.1.0 for a code-scanning uploader (e.g. GitHub codeql-action/upload-sarif), written to a
		// file or to stdout alone. Covers every finding kind (SCA/SAST/secret/misconfig); first-party kinds
		// carry a file:line physical location. Map each component@version to the manifest it was found in
		// so SCA findings get a physical location too (GitHub rejects logical-only locations). The
		// --fail-on gate below still sets the exit code, so the same run both annotates and gates.
		manifestByComp := map[string]string{}
		if res.SBOM != nil {
			if image {
				for _, c := range res.SBOM.Components {
					// An image's paths are inside the image, not in a repository; Syft roots them at "/", which
					// is dropped. If two components share name@version, last write wins.
					if loc := strings.TrimPrefix(c.Location, "/"); loc != "" {
						manifestByComp[c.Name+"@"+c.Version] = loc
					}
				}
			} else {
				// A local directory is scanned in place, so a manifest's recorded path is placed relative to it,
				// the way secret and SAST results already are (#1665).
				manifestByComp = sarifManifestPaths(target, res.SBOM.Components)
			}
		}
		manifestFor := func(f finding.Finding) string {
			if _, comp, ver, ok := vulnerability.ParseDedupKey(f.DedupKey); ok {
				return manifestByComp[comp+"@"+ver]
			}
			return ""
		}
		// Map each vulnerability's dedup key to its fixed version so a code-scanning alert shows the
		// remediation. Keyed by the same dedup key the finding carries (advisory + component + version),
		// because different advisories on the same component are fixed in different releases.
		fixByKey := map[string]string{}
		for _, v := range res.Vulnerabilities {
			if v.FixedVersion != "" {
				fixByKey[vulnerability.DedupKey(v.ID, v.Component, v.Version)] = v.FixedVersion
			}
		}
		fixFor := func(f finding.Finding) string { return fixByKey[f.DedupKey] }
		exemptionFor := func(f finding.Finding) (ports.AIGateExemption, bool) {
			exemption, ok := fpGateExemptions[strings.TrimSpace(f.DedupKey)]
			return exemption, ok
		}
		ruleMeta, rerr := exportcompose.SARIFRuleMeta(ctx)
		if rerr != nil {
			return nil, fmt.Errorf("load rule catalog for sarif: %w", rerr)
		}
		out, err := exportuc.MarshalSARIF(res.Findings, res.ToolVersions["synapse"], scanSARIFOptions(res, exportuc.SARIFOptions{
			Manifest: manifestFor, Fix: fixFor, AIGateExemption: exemptionFor, RuleMeta: ruleMeta,
			RunProperties: scanSARIFProperties(res, findingGateResult, filters),
			Notifications: sarifNotifications(res, filters),
		}))
		if err != nil {
			return nil, fmt.Errorf("encode sarif: %w", err)
		}
		return out, nil
	}

	// SARIF bound for a file is written first and owns nothing on stdout, so it combines with --json or
	// --sbom: a pipeline gets the machine-readable result and the code-scanning upload from one scan
	// (#1665). The other modes below each own stdout.
	if sarifOut && sarifPath != "" {
		out, err := buildSARIF()
		if err != nil {
			return err
		}
		// 0o644: a code-scanning uploader in the same job reads it, and it carries no secret.
		if err := os.WriteFile(sarifPath, append(out, '\n'), 0o644); err != nil {
			return fmt.Errorf("write sarif %s: %w", sarifPath, err)
		}
	}
	switch {
	case sbomOut:
		// CycloneDX to stdout, so nothing else mixes in. This is the SAME renderer the engagement
		// export uses (#412 req 5): a release SBOM produced by a separate path could drift from the one
		// customers get, and an engine we would not trust to describe our own artifact has no business
		// describing theirs.
		doc, mErr := marshalScanCycloneDX(res, time.Now().UTC())
		if mErr != nil {
			return mErr
		}
		// A short write to stdout is a truncated SBOM, which must not read as a successful one.
		if _, wErr := os.Stdout.Write(append(doc, '\n')); wErr != nil {
			return fmt.Errorf("write sbom: %w", wErr)
		}
		// Deferred like the --json summary, so a failed required step is the last thing on stderr ahead
		// of the gate verdict main reports. Stdout keeps the document alone.
		defer writeSBOMCoverageDiagnostic(os.Stderr, res)
	case sarifOut && sarifPath == "":
		out, err := buildSARIF()
		if err != nil {
			return err
		}
		if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
			return fmt.Errorf("write sarif: %w", err)
		}
		defer writeScanCompletionSummary(os.Stderr, res) // deferred like the --json summary below
	case jsonOut:
		// Machine-readable full scan result (for CI / tooling / cross-scanner comparison), to stdout so the
		// human report never mixes in. The --fail-on gate below still sets the exit code.
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(scanJSONDocument{ScanResult: res, Gate: findingGateResult, Filters: filters}); err != nil {
			return fmt.Errorf("encode json result: %w", err)
		}
		// Deferred so it is the last thing the scan prints on every path, a failed push included,
		// ahead of the gate verdict main reports.
		defer writeScanCompletionSummary(os.Stderr, res)
	default:
		if w := scauc.ImageIndexPlatformWarning(res.Image); w != "" {
			fmt.Fprintf(os.Stderr, "synapse-cli: warning: %s\n", w)
		}
		printReport(target, res, pin.Manifest != "")
		for _, note := range filters.notes() {
			fmt.Printf("  note: %s\n", note)
		}
		if sarifOut && sarifPath != "" {
			fmt.Printf("  sarif: %s\n", sarifPath)
		}
	}

	if push.enabled() {
		pushCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if push.pushesEngagement() {
			ruleMeta, rerr := exportcompose.SARIFRuleMeta(pushCtx)
			if rerr != nil {
				return fmt.Errorf("load rule catalog for the engagement ingest: %w", rerr)
			}
			document, merr := exportuc.MarshalSARIF(res.Findings, buildinfo.App(), scanSARIFOptions(res, exportuc.SARIFOptions{RuleMeta: ruleMeta}))
			if merr != nil {
				return fmt.Errorf("encode findings for the engagement ingest: %w", merr)
			}
			ingest, ierr := pushEngagementSARIF(pushCtx, pushHTTPClient(), push, document)
			if ierr != nil {
				// Same rule as the analysis push: a pipeline that asked for its findings to be recorded
				// must not go green because the record did not happen.
				return fmt.Errorf("record engagement findings on the server: %w", ierr)
			}
			reportEngagementIngest(status, push.engagement, ingest)
			if push.sbom {
				if res.SBOM == nil {
					fmt.Fprintln(os.Stderr, "warning: --push-sbom was given but the scan produced no SBOM")
				} else {
					document, serr := marshalScanCycloneDX(res, time.Now().UTC())
					if serr != nil {
						return fmt.Errorf("encode sbom for the engagement import: %w", serr)
					}
					if uerr := pushEngagementSBOM(pushCtx, pushHTTPClient(), push, document); uerr != nil {
						// The findings are already recorded, so this is reported and not fatal: the SBOM is
						// the inventory half of the picture, and losing it must not fail a build twice.
						fmt.Fprintf(os.Stderr, "warning: SBOM not imported for engagement %s: %v\n", push.engagement, uerr)
					} else {
						_, _ = fmt.Fprintf(status, "SBOM imported: %d component(s) on engagement %s\n", len(res.SBOM.Components), push.engagement)
					}
				}
			}
		}
		if push.pushesAnalysis() {
			analysis, console, perr := pushAnalysis(pushCtx, pushHTTPClient(), push, projectResult(res, recordedFindings, recordedChanges, changedLinesOnly))
			if perr != nil {
				// A pipeline that asked for its result to be recorded must not go green because the
				// record silently did not happen, so this is a failure whatever the local gate says.
				return fmt.Errorf("record analysis on the server: %w", perr)
			}
			reportPush(os.Stderr, analysis, console)
			switch {
			case changedLinesOnly && !analysis.ChangedLinesOnly:
				fmt.Fprintln(os.Stderr, "synapse-cli: WARNING: --base limited this result to changed lines, but the server is too old to tell. It may show the result as the Project total and compare the next analysis with it. Upgrade the server, or push without --base.")
			case changedLinesOnly:
				fmt.Fprintln(os.Stderr, "synapse-cli: --base limited this result to changed lines, so the server keeps it in the history as partial: it does not change the Project overview and is not a baseline. Push without --base to record the Project.")
			case recordedFindings != nil:
				fmt.Fprintln(os.Stderr, "synapse-cli: the local report covers changed lines; the full result was recorded, and the server compares it with the target branch")
			}
			if push.source {
				// Best-effort on purpose: the analysis is already recorded and its gate already decided, so
				// failing the pipeline here would turn a Code-view convenience into a build break. The
				// warning names the separate command that retries it against the same analysis.
				manifest, serr := publishSourceFromAnalysis(pushCtx, pushHTTPClient(), push.server, push.token,
					push.project, analysis.ID, target, buildinfo.App())
				switch {
				case serr != nil:
					fmt.Fprintf(os.Stderr, "warning: source not published for analysis %s: %v\n", analysis.ID, serr)
					fmt.Fprintf(os.Stderr, "         the Code view will report source as unavailable; retry with:\n")
					fmt.Fprintf(os.Stderr, "         synapse-cli publish-source --server %s --project %s --analysis %s %s\n",
						push.server, push.project, analysis.ID, target)
				case manifest.Truncated:
					_, _ = fmt.Fprintf(status, "Source published for the Code view: %d files retained, truncated at the server's limit\n", len(manifest.Files))
				default:
					_, _ = fmt.Fprintf(status, "Source published for the Code view: %d files retained\n", len(manifest.Files))
				}
			}
		}
	}

	findingGateResult.writeNotices(os.Stderr)
	if err := findingGateResult.verdict(); err != nil {
		return err
	}
	if err := completeCoverageGate(res, requireComplete); err != nil {
		return err
	}
	return nil
}

// completeCoverageGate is intentionally independent of the finding gate: teams can
// opt into a proof that all required engines completed, while the established
// severity gate remains the default CI contract.
func completeCoverageGate(res *scauc.ScanResult, required bool) error {
	if !required || res.EngineCoverage.Complete() {
		return nil
	}
	return gateFailed("required scan coverage is %s (%d/%d required engine(s) completed)", res.EngineCoverage.Status, res.EngineCoverage.Completed, res.EngineCoverage.Required)
}

// formatToolVersions renders the tool-version map as a stable, readable list. Printing the map with %v
// gave Go's own map syntax in the report ("map[ownsbom:0.2.1 ...]"), in an unspecified order, which is
// noise in a CI log and unusable for anyone diffing two runs.
func formatToolVersions(versions map[string]string) string {
	if len(versions) == 0 {
		return "none"
	}
	names := make([]string, 0, len(versions))
	for name := range versions {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		version := strings.TrimSpace(versions[name])
		if version == "" {
			version = "unknown" // an absent version is stated, never printed as an empty gap
		}
		parts = append(parts, name+" "+version)
	}
	return strings.Join(parts, ", ")
}

// formatLockfiles renders the resolved dependency sources as a comma-separated list rather than Go's
// slice syntax.
func formatLockfiles(lockfiles []string) string {
	if len(lockfiles) == 0 {
		return "none"
	}
	return strings.Join(lockfiles, ", ")
}

// formatFindingKinds breaks the promoted count down into the security kinds and the code-quality ones, so
// a reader is not left judging a security result by a single number that a few hundred maintainability
// findings dominate. Both are reported; only the split is stated.
func formatFindingKinds(findings []finding.Finding) string {
	byKind := map[finding.Kind]int{}
	for _, f := range findings {
		kind := f.Kind
		if kind == "" {
			kind = finding.KindSCA // the legacy empty kind is SCA
		}
		byKind[kind]++
	}
	count := func(kinds ...finding.Kind) (int, []string) {
		total := 0
		var parts []string
		for _, k := range kinds {
			if n := byKind[k]; n > 0 {
				total += n
				parts = append(parts, fmt.Sprintf("%s %d", k, n))
			}
		}
		return total, parts
	}
	secTotal, secParts := count(finding.KindSCA, finding.KindSAST, finding.KindSecret, finding.KindMisconfig)
	cqTotal, cqParts := count(finding.KindQuality, finding.KindReliability)
	if secTotal == 0 && cqTotal == 0 {
		return ""
	}
	var groups []string
	if secTotal > 0 {
		groups = append(groups, fmt.Sprintf("security %d [%s]", secTotal, strings.Join(secParts, ", ")))
	}
	if cqTotal > 0 {
		groups = append(groups, fmt.Sprintf("code quality %d [%s]", cqTotal, strings.Join(cqParts, ", ")))
	}
	return " – " + strings.Join(groups, " · ")
}

func markComplianceScope(res *scauc.ScanResult, scanFindings int) {
	if res.Compliance != nil && scanFindings > len(res.Findings) {
		res.Compliance.InputScope = "scan_before_cli_filters"
	}
}

// marshalScanCycloneDX renders the scan's SBOM in the CycloneDX form that both the --sbom
// output and the engagement SBOM import expect, carrying the image platform and digests.
func marshalScanCycloneDX(res *scauc.ScanResult, created time.Time) ([]byte, error) {
	return scauc.MarshalCycloneDXForImage(res.SBOM, res.Target, created, res.Image)
}

func printReport(target string, res *scauc.ScanResult, pinned bool) {
	fmt.Printf("\nSynapse scan – %s\n", target)
	fmt.Printf("  tools: %s · vuln-db: %s\n", formatToolVersions(res.ToolVersions), res.VulnDBSnapshot)
	// A confident result can still carry a caveat, such as versions a resolver pinned at scan time. It stays
	// confident and says so, with the caveat as a note; only a result that is not confident is incomplete.
	if res.Completeness.Confident {
		fmt.Printf("  completeness: confident (%d/%d components resolved; lockfiles %s)\n",
			res.Completeness.ComponentsResolved, res.Completeness.ComponentsTotal, formatLockfiles(res.Completeness.Lockfiles))
		if w := res.Completeness.Warning; w != "" {
			fmt.Printf("  note: %s\n", w)
		}
	} else if w := res.Completeness.Warning; w != "" {
		fmt.Printf("  ! INCOMPLETE SCAN: %s\n", w)
	} else {
		fmt.Printf("  ! INCOMPLETE SCAN: %d/%d components resolved\n", res.Completeness.ComponentsResolved, res.Completeness.ComponentsTotal)
	}
	if res.SBOM != nil {
		fmt.Printf("  components: %d\n", len(res.SBOM.Components))
	}
	if img := res.Image; img != nil { // Epic D: container layer attribution + base-image estimate
		fmt.Printf("  image: %s", img.Reference)
		if img.Digest != "" {
			fmt.Printf(" @ %s", img.Digest)
		}
		fmt.Printf(" (%s)\n", img.PlatformString())
		if img.IndexDigest != "" {
			if pinned {
				fmt.Printf("    index: %s, not scanned: %s\n", img.IndexDigest, strings.Join(img.UnscannedPlatforms, ", "))
			} else {
				fmt.Printf("    index: %s, not scanned: %s (use --platform to pick one, or --platform all)\n", img.IndexDigest, strings.Join(img.UnscannedPlatforms, ", "))
			}
		}
		fmt.Printf("    layers: %d total – %d base (estimated OS/distro), %d application\n",
			len(img.Layers), img.BaseLayerCount, len(img.Layers)-img.BaseLayerCount)
	}
	if d := res.Distro; d != nil { // Epic E: captured OS distribution + End-of-Life flag
		name := d.ID + " " + d.Version
		if d.Codename != "" {
			name += " (" + d.Codename + ")"
		}
		switch {
		case d.EndOfLife:
			fmt.Printf("  distro: %s – ! END-OF-LIFE since %s (no security updates; %s)\n", name, d.EOLDate, d.Source)
		case d.Known:
			fmt.Printf("  distro: %s – supported until %s\n", name, d.EOLDate)
		default:
			fmt.Printf("  distro: %s – EOL status unknown (not in the curated table)\n", name)
		}
	}
	if len(res.Coverage) > 0 { // per-ecosystem breakdown so a thin ecosystem isn't hidden behind the global number
		fmt.Printf("  coverage by ecosystem:\n")
		for _, c := range res.Coverage {
			fmt.Printf("    %-12s %d/%d resolved\n", c.Ecosystem, c.Resolved, c.Components)
		}
	}
	if q := res.SBOMQuality; len(q.Elements) > 0 { // NTIA + semantic describe-quality of the SBOM (distinct from coverage)
		mark := "NTIA minimum elements present"
		if !q.NTIAMet {
			mark = "! NTIA GAPS"
		}
		fmt.Printf("  sbom quality: %d/100 (NTIA %d/100) – %s\n", q.Score, q.NTIAScore, mark)
		for _, e := range q.Elements { // surface each thin score-feeding dimension so the gap is actionable
			if e.Category != sbom.QualityCategoryCompliance && e.Score < 100 && e.Detail != "" {
				fmt.Printf("    %-26s %3d/100 – %s\n", e.Label, e.Score, e.Detail)
			}
		}
		// Compliance-only signals gate a profile but deliberately do NOT feed the blended score above; label them
		// so a "100/100" headline beside a "0/100" strong-checksum line does not read as a contradiction.
		firstCompliance := true
		for _, e := range q.Elements {
			if e.Category != sbom.QualityCategoryCompliance || e.Score >= 100 || e.Detail == "" {
				continue
			}
			if firstCompliance {
				fmt.Printf("    profile-only signals (do not affect the score above):\n")
				firstCompliance = false
			}
			fmt.Printf("      %-24s %3d/100 – %s\n", e.Label, e.Score, e.Detail)
		}
		for _, p := range q.Profiles { // explicit per-standard PASS/FAIL a regulated buyer can cite
			fmt.Printf("    %s\n", p.Summary)
		}
	}
	fmt.Printf("  vulnerabilities: %d", len(res.Vulnerabilities))
	if counts := countVulnSeverity(res); counts != "" {
		fmt.Printf(" (%s)", counts)
	}
	fmt.Println()
	if denied, warned := countLicenses(res.Licenses); denied+warned > 0 {
		fmt.Printf("  licenses: %d denied, %d warned\n", denied, warned)
	}
	if reach, unref := countReachability(res.SBOM.Components); reach+unref > 0 {
		fmt.Printf("  reachability (JVM, coarse): %d referenced, %d unreferenced by app code\n", reach, unref)
	}
	fmt.Printf("  findings (promoted): %d%s\n", len(res.Findings), formatFindingKinds(res.Findings))
	if len(res.SLAs) > 0 {
		overdue := 0
		for _, item := range res.SLAs {
			if item.Overdue {
				overdue++
			}
			fmt.Printf("    SLA %-9s %-13s mitigate %s · remediate %s · %s\n",
				item.Assessment.Result.Tier, item.EffectiveState,
				item.Assessment.Result.MitigateBy.Format("2006-01-02"),
				item.Assessment.Result.RemediateBy.Format("2006-01-02"), item.Assessment.FindingID)
		}
		fmt.Printf("  remediation SLA: %d assessed, %d overdue (policy %s)\n",
			len(res.SLAs), overdue, res.SLAs[0].Assessment.Result.ConfigVersion)
	}
	if note := severityFloorNote(res); note != "" {
		fmt.Printf("  note: %s\n", note)
	}
	if res.VulnsBelowThreshold > 0 {
		fmt.Printf("  ! %d detected vulnerabilities are BELOW the '%s' severity floor and were NOT promoted "+
			"(set SYNAPSE_FINDING_MIN_SEVERITY=info to promote every detected vuln)\n", res.VulnsBelowThreshold, res.MinSeverity)
	}
	if res.UnfixedSuppressed > 0 {
		fmt.Printf("  ! %d detected vulnerabilities have NO upstream fix and were suppressed by --ignore-unfixed\n", res.UnfixedSuppressed)
	}
	for _, w := range reportWarnings(res) {
		fmt.Printf("  ! %s\n", w)
	}
	writeIaCUnprocessedInputs(os.Stdout, res.IaCUnprocessedInputs, res.EngineOutcomes)
	for _, note := range resultLimitNotes(res) {
		fmt.Printf("  note: %s\n", note)
	}
	if n := len(res.SuppressedFindings); n > 0 {
		fmt.Printf("  accepted-risk via .synapseignore: %d (still reported + evidence-sealed; exempt from --fail-on)\n", n)
		for _, s := range res.SuppressedFindings {
			reason := s.Reason
			if reason == "" {
				reason = "(no reason given)"
			}
			fmt.Printf("    - %s  [%s]  %s\n", s.Title, s.RuleID, reason)
		}
	}
	for _, id := range res.ExpiredSuppressions {
		fmt.Printf("  ! .synapseignore rule %q has EXPIRED – no longer accepted; the finding trips --fail-on again. Refresh or remove it\n", id)
	}
	for _, id := range res.MalformedSuppressions {
		fmt.Printf("  ! .synapseignore rule %q has an UNPARSEABLE exp: date – not applied (fail-safe). Fix it to YYYY-MM-DD\n", id)
	}
	if n := len(res.NeedsVerification); n > 0 {
		fmt.Printf("  needs-verify (precise): %d single-source vuln(s) quarantined – still reported + sealed, exempt from --fail-on\n", n)
		for _, v := range res.NeedsVerification {
			fmt.Printf("    - %s\n", v.Title)
		}
	}
	for _, f := range res.Findings {
		kev := ""
		if f.KEV {
			kev = " [KEV]"
		}
		// Only show the risk column when it is actually computed (KEV→EPSS×CVSS enrichment). The CLI does
		// not populate it, so printing "risk 0.00" for every finding reads as a broken tool.
		risk := ""
		if f.RiskScore > 0 {
			risk = fmt.Sprintf(" risk %5.2f", f.RiskScore)
		}
		fmt.Printf("    %-9s%s  %s%s\n", f.Severity, risk, f.Title, kev)
	}
	if c := res.Compliance; c != nil {
		scope := ""
		if c.MinSeverity != "" && c.MinSeverity != "info" {
			scope = " (evaluated over findings ≥ " + c.MinSeverity
			if c.IgnoreUnfixed {
				scope += ", unfixed excluded"
			}
			scope += ")"
		} else if c.IgnoreUnfixed {
			scope = " (unfixed vulns excluded)"
		}
		if c.InputScope == "scan_before_cli_filters" {
			scope += " (full scan before CLI filters)"
		}
		// AppSec-baseline benchmark only (per-control PASS/FAIL over this scan's findings). This is NOT a
		// framework certification or a full-framework assessment (interpretive frameworks are out of scope,
		// docs/adr/0009); the count is over the baseline controls this scan evaluated.
		fmt.Printf("\n  compliance: %s v%s – %d/%d baseline controls passing%s (AppSec baseline benchmark, not a framework certification)\n", c.Title, c.Version, c.Passed, c.Passed+c.Failed, scope)
		for _, r := range c.Results {
			status := "PASS"
			if !r.Passed {
				status = "FAIL"
			}
			fmt.Printf("    [%s] %-14s %s\n", status, r.Control.ID, r.Control.Title)
			for _, e := range r.Evidence {
				fmt.Printf("           - %s\n", e)
			}
		}
		fmt.Printf("  %s\n", narrative.CategorySummary(c.Frameworks))
	}
	fmt.Println()
}

func countVulnSeverity(res *scauc.ScanResult) string {
	order := []shared.Severity{"critical", "high", "medium", "low", "info"}
	n := map[shared.Severity]int{}
	for _, v := range res.Vulnerabilities {
		n[v.Severity]++
	}
	out := ""
	for _, s := range order {
		if n[s] > 0 {
			if out != "" {
				out += ", "
			}
			out += fmt.Sprintf("%s %d", s, n[s])
		}
	}
	return out
}

func countLicenses(lics []ports.LicenseFinding) (denied, warned int) {
	for _, l := range lics {
		switch l.Verdict {
		case ports.LicenseDeny:
			denied++
		case ports.LicenseWarn:
			warned++
		}
	}
	return denied, warned
}

// countReachability tallies the coarse JVM class-reachability verdicts. Both are 0 when no JVM
// reachability was computed (non-JVM / not-built / disabled), so the caller prints nothing.
func countReachability(comps []sbom.Component) (referenced, unreferenced int) {
	for _, c := range comps {
		switch c.Reachability {
		case sbom.ReachabilityReachable:
			referenced++
		case sbom.ReachabilityUnreferenced:
			unreferenced++
		}
	}
	return referenced, unreferenced
}

// selectedSemanticEngines names the semantic taint engines the configuration selected, in a stable order.
// The CLI does not run them; naming them is how an operator learns that this entry point will not, rather
// than reading an outcome that says nobody asked.
func selectedSemanticEngines(cfg config.Config) []string {
	var out []string
	for _, e := range []struct {
		name string
		on   bool
	}{
		{"taint_go", cfg.TaintEnabled},
		{"taint_python", cfg.PythonTaintEnabled},
		{"taint_javascript", cfg.JsTaintEnabled},
		{"taint_java", cfg.JavaTaintEnabled},
	} {
		if e.on {
			out = append(out, e.name)
		}
	}
	return out
}
