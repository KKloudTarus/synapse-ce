package report

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2"
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

func sampleEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		Name:   "acme-q3",
		Client: "Acme",
		Scope: engagement.Scope{
			InScope: []engagement.Target{{Kind: engagement.TargetRepo, Value: "/srv/app"}},
		},
	}
}

func sampleFindings() []finding.Finding {
	return []finding.Finding{
		{Title: "CVE-2020-7471 in django@2.2.0", Severity: shared.SeverityCritical, Status: finding.StatusConfirmed, RiskScore: 8.5, KEV: true},
		{Title: "Denied license: GPL-3.0-only", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
	}
}

func TestRenderDeterministic(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	r := NewRenderer()
	a, err := r.Render(context.Background(), sampleEngagement(), sampleFindings(), ports.ReportInsight{HasScan: true, LicensePct: 92, LicenseDetected: 50, EvidenceIntact: true, EvidenceCount: 1, EvidenceHead: "abc123", ReproScore: 85}, at, "v1.2.3")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !bytes.HasPrefix(a, []byte("%PDF-")) {
		t.Fatalf("output is not a PDF: %q", a[:min(8, len(a))])
	}
	// Cross a wall-clock second so a leaking time.Now() (e.g. PDF /ModDate) would
	// diverge the bytes; the renderer must pin every date to the inputs.
	time.Sleep(1100 * time.Millisecond)
	b, err := r.Render(context.Background(), sampleEngagement(), sampleFindings(), ports.ReportInsight{HasScan: true, LicensePct: 92, LicenseDetected: 50, EvidenceIntact: true, EvidenceCount: 1, EvidenceHead: "abc123", ReproScore: 85}, at, "v1.2.3")
	if err != nil {
		t.Fatalf("render (second): %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("render is not byte-deterministic for identical inputs (%d vs %d bytes)", len(a), len(b))
	}
}

func TestRenderEmptyFindings(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	pdf, err := NewRenderer().Render(context.Background(), &engagement.Engagement{Name: "empty"}, nil, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatal("output is not a PDF")
	}
}

func TestPDFSectionStartPageBoundary(t *testing.T) {
	for _, tc := range []struct {
		name      string
		remaining float64
		groupPage int
	}{
		{"below", 15.99, 1},
		{"exact", 16, 0},
		{"above", 16.01, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := documentConfig(time.Unix(0, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			usableHeight := cfg.Dimensions.Height - cfg.Margins.Top - cfg.Margins.Bottom
			m := maroto.New(cfg)
			m.AddRows(text.NewRow(usableHeight-tc.remaining, "Previous content"))
			sectionWithFirstValue(m, "Heading", text.NewCol(12, "First value", props.Text{Size: 9}))
			m.AddRows(text.NewRow(5, "Later value"))
			pages := m.GetStructure().GetNexts()
			if len(pages) != 2 {
				t.Fatalf("expected two pages, got %d", len(pages))
			}
			for i, page := range pages {
				groups := 0
				for _, r := range page.GetNexts() {
					if r.GetData().Type == "section start" {
						groups++
					}
				}
				want := 0
				if i == tc.groupPage {
					want = 1
				}
				if groups != want {
					t.Errorf("page %d has %d section starts, want %d", i+1, groups, want)
				}
			}
		})
	}
}

func TestRenderPDFSectionHeadingsKeepFirstValues(t *testing.T) {
	insight := ports.ReportInsight{
		HasScan:        true,
		EvidenceIntact: true,
		ReproScore:     50,
		PinnedInputs:   []string{"scanner version"},
		UnpinnedInputs: []string{"vulnerability data"},
	}
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	cfg, err := documentConfig(at)
	if err != nil {
		t.Fatal(err)
	}
	bottomMargin := cfg.Margins.Bottom * 72 / 25.4
	renderer := NewRenderer()
	// Counts past 24 also cover a page break where the PDF cursor ends just past the break line.
	for count := 0; count <= 50; count++ {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			findings := make([]finding.Finding, count)
			for i := range findings {
				findings[i] = finding.Finding{Title: fmt.Sprintf("Finding %02d", i+1), Kind: finding.KindManual, Severity: shared.SeverityMedium, Status: finding.StatusConfirmed}
			}
			pdf, err := renderer.Render(context.Background(), sampleEngagement(), findings, insight, at, "v1")
			if err != nil {
				t.Fatal(err)
			}
			again, err := renderer.Render(context.Background(), sampleEngagement(), findings, insight, at, "v1")
			if err != nil || !bytes.Equal(pdf, again) {
				t.Fatalf("repeat export changed: %v", err)
			}
			runs := pdfPlacedRuns(t, pdf)
			if pages, last := bytes.Count(pdf, []byte("/Type /Page\n")), runs[len(runs)-1].page; pages != last {
				t.Errorf("PDF has %d pages, but text ends on page %d", pages, last)
			}
			for _, run := range runs {
				if run.text != "" && run.y < bottomMargin {
					t.Errorf("%+v is below the %.2fpt bottom margin", run, bottomMargin)
				}
			}
			previous := -1
			for _, section := range []struct{ heading, first string }{
				{"Compliance Control Mapping", "Mapping applied"},
				{"License summary", "Coverage: 0%"},
				{"Scan completeness", "Required-engine coverage:"},
				{"Evidence integrity", "no evidence recorded"},
				{"Reproducibility", "Reproducibility score:"},
			} {
				headings := 0
				for i, run := range runs {
					if run.text != section.heading {
						continue
					}
					headings++
					if i < previous {
						t.Errorf("heading %q moved before the previous section", section.heading)
					}
					previous = i
					if i+1 == len(runs) || runs[i+1].page != run.page || !strings.HasPrefix(runs[i+1].text, section.first) {
						t.Errorf("page %d has heading %q without its first value %q", run.page, section.heading, section.first)
					}
				}
				if headings != 1 {
					t.Errorf("heading %q appeared %d times", section.heading, headings)
				}
			}
		})
	}
}

func TestPDFSectionStartsKeepTheNextPageBreak(t *testing.T) {
	cfg, err := documentConfig(time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	usableHeight := cfg.Dimensions.Height - cfg.Margins.Top - cfg.Margins.Bottom
	m := maroto.New(cfg)
	const starts = 6
	for i := range starts {
		sectionWithFirstValue(m, fmt.Sprintf("Heading %d", i), text.NewCol(12, "First value", props.Text{Size: 9}))
	}
	// Each single-line start takes 4 + 7 + 5 mm; leave 2 mm so the next row must break.
	m.AddRows(text.NewRow(usableHeight-starts*16-2, "Filler"))
	m.AddRows(text.NewRow(5, "Next page"))
	doc, err := m.Generate()
	if err != nil {
		t.Fatal(err)
	}
	runs := pdfPlacedRuns(t, doc.GetBytes())
	i := slices.IndexFunc(runs, func(r pdfPlacedRun) bool { return r.text == "Next page" })
	if i < 0 || runs[i].page != 2 {
		t.Fatalf("got index %d in %+v, want the next row on page 2", i, runs)
	}
}

func TestPDFSectionStartWithWrappedFirstValue(t *testing.T) {
	cfg, err := documentConfig(time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	usableHeight := cfg.Dimensions.Height - cfg.Margins.Top - cfg.Margins.Bottom
	m := maroto.New(cfg)
	m.AddRows(text.NewRow(usableHeight-16, "Previous content"))
	sectionWithFirstValue(m, "Heading", text.NewCol(12, "Beginning "+strings.Repeat("wrapped value ", 24)+"Ending", props.Text{Size: 9}))
	m.AddRows(text.NewRow(5, "Following", props.Text{Size: 9}))
	doc, err := m.Generate()
	if err != nil {
		t.Fatal(err)
	}
	runs := pdfPlacedRuns(t, doc.GetBytes())
	var lines []pdfPlacedRun
	for _, match := range []func(string) bool{
		func(s string) bool { return s == "Heading" },
		func(s string) bool { return strings.HasPrefix(s, "Beginning") },
		func(s string) bool { return strings.HasSuffix(s, "Ending") },
		func(s string) bool { return s == "Following" },
	} {
		i := slices.IndexFunc(runs, func(r pdfPlacedRun) bool { return match(r.text) })
		if i < 0 || runs[i].page != 2 {
			t.Fatalf("line %d: got index %d in %+v, want it on page 2", len(lines), i, runs)
		}
		lines = append(lines, runs[i])
	}
	if lines[1].y == lines[2].y {
		t.Fatalf("first value did not wrap: %+v", lines[1])
	}
	// Baselines grow upward; each line must clear the next line's font size.
	for i := 1; i < len(lines); i++ {
		if lines[i-1].y-lines[i].y < lines[i].size {
			t.Errorf("%+v overlaps %+v", lines[i-1], lines[i])
		}
	}
}

func TestPDFPostureQualifiesIncompleteEngineCoverage(t *testing.T) {
	partial := ports.ReportInsight{HasScan: true, EngineCoverage: scanrun.EngineCoverage{Status: scanrun.CoverageComplete, Required: 3, Completed: 3}, EngineOutcomes: []scanrun.EngineOutcome{{Engine: "sast", Execution: scanrun.EngineTimedOut, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonDeadlineExceeded, Required: true}}}
	if got := narrative.Posture(0, 1, 1, partial); !bytes.Contains([]byte(got), []byte("ELEVATED RISK")) || !bytes.Contains([]byte(got), []byte("lower bound")) {
		t.Fatalf("high-risk partial posture = %q", got)
	}
	if got := narrative.Posture(0, 0, 0, partial); !bytes.Contains([]byte(got), []byte("INCONCLUSIVE")) {
		t.Fatalf("zero-finding partial posture = %q", got)
	}
	if got := narrative.Posture(0, 0, 1, ports.ReportInsight{HasScan: true, EngineCoverage: scanrun.EngineCoverage{Status: scanrun.CoverageComplete, Required: 2, Completed: 2}}); !bytes.Contains([]byte(got), []byte("INCONCLUSIVE")) {
		t.Fatalf("historical unknown posture = %q", got)
	}
}

func TestRenderPDFWithEngineCoverage(t *testing.T) {
	insight := ports.ReportInsight{
		HasScan:        true,
		EngineCoverage: scanrun.EngineCoverage{Status: scanrun.CoveragePartial, Required: 3, Completed: 2},
		EngineOutcomes: []scanrun.EngineOutcome{
			{Engine: "secrets", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Required: true},
			{Engine: "sast", Execution: scanrun.EngineTimedOut, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonDeadlineExceeded, Required: true},
		},
	}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), nil, insight, time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC), "v1")
	if err != nil {
		t.Fatalf("render partial coverage PDF: %v", err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatal("output is not a PDF")
	}
	rows := reportEngineOutcomes(insight.EngineOutcomes)
	if len(rows) != 2 || rows[0].Engine != "sast" || rows[0].Reason != scanrun.ReasonDeadlineExceeded {
		t.Fatalf("PDF engine outcome rows = %+v", rows)
	}
}

func TestRenderLongCompletenessWarningKeepsEngineTableBelowWarning(t *testing.T) {
	pdftotext, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is not installed")
	}

	// This is deliberately longer than a single report line. It mirrors an
	// unresolved Maven dependency warning, which must grow before the engine
	// table is placed below it.
	note := "Unresolved build system(s) present: maven. Their dependencies are NOT fully captured (the transitive tree wasn't resolved from source), so this result is INCOMPLETE – a low finding count does NOT mean clean. For a COMPLETE scan: Maven has no lockfile – scan a BUILT artifact (`mvn package`, then scan the produced JAR or `target/`), or resolve the tree first (`mvn dependency:copy-dependencies -DoutputDirectory=target/deps`) and scan that directory."
	insight := ports.ReportInsight{
		HasScan:          true,
		CompletenessNote: note,
		CoverageWarnings: []string{"1 image-filesystem infrastructure-as-code attribute did not resolve to a value: modules/vol/main.tf:5: encrypted"},
		EngineCoverage:   scanrun.EngineCoverage{Status: scanrun.CoveragePartial, Required: 2, Completed: 1},
		EngineOutcomes: []scanrun.EngineOutcome{
			{Engine: "dependency_resolution", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonDependencyUnresolved, Required: true},
		},
	}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), nil, insight, time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC), "v1")
	if err != nil {
		t.Fatalf("render report: %v", err)
	}

	words := pdfWordPositions(t, pdftotext, pdf)
	if _, ok := wordPosition(words, "directory."); !ok {
		t.Fatalf("long completeness warning was not rendered: %v", words)
	}
	if _, ok := wordPosition(words, "modules/vol/main.tf:5:"); !ok {
		t.Fatalf("source warning location was not rendered: %v", words)
	}
	lastWarning, ok := wordPosition(words, "encrypted")
	if !ok {
		t.Fatalf("source warning was not rendered: %v", words)
	}
	engineHeader, ok := wordPosition(words, "ENGINE")
	if !ok {
		t.Fatalf("engine table header was not rendered: %v", words)
	}
	if engineHeader.page < lastWarning.page || (engineHeader.page == lastWarning.page && engineHeader.y <= lastWarning.y) {
		t.Fatalf("engine table begins at page %d y=%.2f before warning ends at page %d y=%.2f", engineHeader.page, engineHeader.y, lastWarning.page, lastWarning.y)
	}
}

type pdfWord struct {
	text          string
	page          int
	y             float64
	right, bottom float64
}

var wordRE = regexp.MustCompile(`<word xMin="[^"]+" yMin="([^"]+)" xMax="([^"]+)" yMax="([^"]+)">([^<]+)</word>`)

func pdfWordPositions(t *testing.T, pdftotext string, pdf []byte) []pdfWord {
	t.Helper()
	directory := t.TempDir()
	input := filepath.Join(directory, "report.pdf")
	output := filepath.Join(directory, "report.xhtml")
	if err := os.WriteFile(input, pdf, 0o600); err != nil {
		t.Fatalf("write PDF for layout extraction: %v", err)
	}
	if out, err := exec.Command(pdftotext, "-bbox", input, output).CombinedOutput(); err != nil {
		t.Fatalf("extract PDF layout: %v: %s", err, out)
	}
	markup, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read PDF layout: %v", err)
	}
	pages := strings.Split(string(markup), "<page ")
	words := make([]pdfWord, 0)
	for page, markup := range pages[1:] {
		matches := wordRE.FindAllSubmatch([]byte(markup), -1)
		for _, match := range matches {
			y, err := strconv.ParseFloat(string(match[1]), 64)
			if err != nil {
				t.Fatalf("parse word y coordinate %q: %v", match[1], err)
			}
			right, err := strconv.ParseFloat(string(match[2]), 64)
			if err != nil {
				t.Fatal(err)
			}
			bottom, err := strconv.ParseFloat(string(match[3]), 64)
			if err != nil {
				t.Fatal(err)
			}
			words = append(words, pdfWord{text: string(match[4]), page: page + 1, y: y, right: right, bottom: bottom})
		}
	}
	return words
}

func wordPosition(words []pdfWord, word string) (pdfWord, bool) {
	for _, candidate := range words {
		if strings.EqualFold(candidate.text, word) {
			return candidate, true
		}
	}
	return pdfWord{}, false
}

func TestPDFPostureQualifiesMixedCurrentAndRetainedResults(t *testing.T) {
	insight := ports.ReportInsight{
		HasScan:                 true,
		ExecutionMode:           "licenses",
		IncludesPreviousResults: true,
		EngineCoverage:          scanrun.EngineCoverage{Status: scanrun.CoverageComplete, Required: 3, Completed: 3},
		EngineOutcomes: []scanrun.EngineOutcome{
			{Engine: "sca", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Required: true},
			{Engine: "licenses", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Required: true},
		},
	}
	if got := narrative.Posture(0, 0, 1, insight); !bytes.Contains([]byte(got), []byte("INCONCLUSIVE")) || !bytes.Contains([]byte(got), []byte("previous execution")) {
		t.Fatalf("mixed low-risk PDF posture = %q", got)
	}
	if got := narrative.Posture(0, 1, 1, insight); !bytes.Contains([]byte(got), []byte("ELEVATED RISK")) || !bytes.Contains([]byte(got), []byte("whole-assessment")) {
		t.Fatalf("mixed high-risk PDF posture = %q", got)
	}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), nil, insight, time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC), "v1")
	if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("render mixed PDF: err=%v prefix=%q", err, pdf[:min(8, len(pdf))])
	}
}

func TestPDFWrapsUnreadablePathSuffixesAcrossPages(t *testing.T) {
	pdftotext, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is not installed")
	}
	var paths []string
	for n := range ports.MaxUnreadablePaths {
		paths = append(paths, fmt.Sprintf("team/%s/suffix-%02d.go", strings.Repeat("W", 200), n))
	}
	insight := ports.ReportInsight{HasScan: true, CoverageWarnings: []string{"Unreadable files: " + strings.Join(paths, ", ") + "."},
		EngineOutcomes: []scanrun.EngineOutcome{{Engine: "sast", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonTruncated}},
	}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), nil, insight, time.Unix(0, 0), "test")
	if err != nil {
		t.Fatal(err)
	}
	words := pdfWordPositions(t, pdftotext, pdf)
	var text strings.Builder
	for _, word := range words {
		text.WriteString(word.text)
		if strings.Contains(word.text, "WWW") || strings.Contains(word.text, "suffix-") {
			// This renderer uses A4 with a 10mm margin. These bounds also detect text
			// rendered across the footer without a page break.
			if word.right > 569 || word.y < 25 || word.bottom > 817 {
				t.Fatalf("path outside text area: %+v", word)
			}
		}
	}
	for _, p := range paths {
		if !strings.Contains(text.String(), p) {
			t.Errorf("PDF omitted %s", filepath.Base(p))
		}
	}
	if !strings.Contains(text.String(), "ENGINE") || len(words) == 0 || words[len(words)-1].page < 2 {
		t.Fatal("missing engine header after multipage warning")
	}
}

func TestRenderPDFIncludesUndecidedReachability(t *testing.T) {
	findings := sampleFindings()
	findings[0].ID = "finding-1"
	const reason = "Reachability: undecided (the source calls this name without naming its library)"
	insight := ports.ReportInsight{UndecidedReachability: map[string]string{"finding-1": reason}}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, insight, pdfTextAt, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if got := drawnText(t, pdf); !strings.Contains(got, reason) {
		t.Fatalf("PDF missing reason: %s", got)
	}
}
