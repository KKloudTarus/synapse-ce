package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
)

func TestWriteCSAFCoverageWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		coverage ownadvisory.CSAFCoverage
		want     []string
	}{
		{name: "fully associated input prints nothing"},
		{
			name: "unresolved streams are itemised",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "BaseOS-EUS", PlatformCPE: "cpe:/o:redhat:rhel_eus:9::baseos", Reason: ownadvisory.CSAFReasonStreamMinor, Bindings: 2},
					{PlatformID: "7Server-ELS", Reason: ownadvisory.CSAFReasonUnsupportedPlatform, Bindings: 1024, AtBound: true},
				},
				EntriesTruncated: true,
			},
			want: []string{
				"synapse-cli: warning: at least 1026 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   BaseOS-EUS (cpe:/o:redhat:rhel_eus:9::baseos): release stream does not name one minor release, 2 bindings\n",
				"synapse-cli: warning:   7Server-ELS: unsupported Red Hat Enterprise Linux platform, at least 1024 bindings\n",
				"synapse-cli: warning:   further platform entries were not itemised; their bindings are not in the total\n",
			},
		},
		{
			name: "a capped entry alone makes the total a lower bound",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "7Server-ELS", Reason: ownadvisory.CSAFReasonUnsupportedPlatform, Bindings: 1024, AtBound: true},
				},
			},
			want: []string{
				"synapse-cli: warning: at least 1024 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   7Server-ELS: unsupported Red Hat Enterprise Linux platform, at least 1024 bindings\n",
			},
		},
		{
			name: "an untruncated report prints an exact total",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "BaseOS-EUS", Reason: ownadvisory.CSAFReasonStreamMinor, Bindings: 2},
				},
			},
			want: []string{
				"synapse-cli: warning: 2 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   BaseOS-EUS: release stream does not name one minor release, 2 bindings\n",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			writeCSAFCoverageWarning(&out, tc.coverage)
			if got, want := out.String(), strings.Join(tc.want, ""); got != want {
				t.Fatalf("warning:\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestCSAFDirFeedCoverageReachesTheWarning reads the sanitized RHEL 9.4 EUS fixtures through the same feed the
// sync-advisories --csaf command uses, and checks every unresolved binding reaches the printed warning.
func TestCSAFDirFeedCoverageReachesTheWarning(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"csaf-redhat-rhel94-eus-baseos.json", "csaf-redhat-rhel94-eus-appstream.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "infrastructure", "tools", "ownadvisory", "testdata", name))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	feed := ownadvisory.NewCSAFDirFeed(dir)
	ingested := 0
	if _, err := feed.Each(t.Context(), func(advisory.Advisory) error {
		ingested++
		return nil
	}); err != nil {
		t.Fatalf("Each: %v", err)
	}
	if ingested != 4 {
		t.Fatalf("want 4 advisories with an association, got %d", ingested)
	}
	var out bytes.Buffer
	writeCSAFCoverageWarning(&out, feed.Coverage())
	text := out.String()
	for _, want := range []string{
		"3 Red Hat package bindings",
		"BaseOS-EUS (cpe:/o:redhat:rhel_eus:9::baseos): " + ownadvisory.CSAFReasonStreamMinor,
		"AppStream-9.4.0.Z.EUS (cpe:/a:redhat:rhel_eus:9.4::appstream): " + ownadvisory.CSAFReasonModularPackage,
		"7Server-ELS (cpe:/o:redhat:rhel_els:7): " + ownadvisory.CSAFReasonUnsupportedPlatform,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("warning is missing %q:\n%s", want, text)
		}
	}
}

// The CSAF summary keeps deliveries, distinct input ids and persisted records apart, and names the
// current revision as the last one the writer accepted. A skipped final revision is reported, because
// the revision last in path order is then not the stored one.
func TestWriteCSAFDeliverySummary(t *testing.T) {
	type delivery struct {
		id       string
		skipped  bool
		document string
	}
	const head = "synapse-cli: CSAF input delivered %d advisory records for %d distinct advisory ids; the writer persisted %d records and skipped %d as conflicting; an id keeps the packages of every document that describes it, each from the last revision the writer accepted unless it was later displaced\n"
	for _, tc := range []struct {
		name       string
		deliveries []delivery
		distinct   int
		want       string
	}{
		{
			name:       "every revision accepted",
			deliveries: []delivery{{id: "RHSA-1", skipped: false}, {id: "RHSA-1", skipped: false}, {id: "RHSA-2", skipped: false}, {id: "RHSA-2", skipped: false}},
			distinct:   2,
			want:       fmt.Sprintf(head, 4, 2, 4, 0),
		},
		{
			name:       "final revision skipped after an accepted one",
			deliveries: []delivery{{id: "RHSA-1", skipped: false}, {id: "RHSA-1", skipped: true}, {id: "RHSA-2", skipped: false}},
			distinct:   2,
			want: fmt.Sprintf(head, 3, 2, 2, 1) +
				"synapse-cli: the last delivered revision was skipped for 1 pairs of document and advisory id: 1 keep an earlier revision accepted in this run, 0 have no earlier revision remaining current from this run\n",
		},
		{
			name:       "only revision skipped",
			deliveries: []delivery{{id: "RHSA-1", skipped: true}, {id: "RHSA-2", skipped: false}},
			distinct:   2,
			want: fmt.Sprintf(head, 2, 2, 1, 1) +
				"synapse-cli: the last delivered revision was skipped for 1 pairs of document and advisory id: 0 keep an earlier revision accepted in this run, 1 have no earlier revision remaining current from this run\n",
		},
		{
			name:       "skipped revision followed by an accepted one",
			deliveries: []delivery{{id: "RHSA-1", skipped: false}, {id: "RHSA-1", skipped: true}, {id: "RHSA-1", skipped: false}},
			distinct:   1,
			want:       fmt.Sprintf(head, 3, 1, 2, 1),
		},
		{
			name:       "revision of one document skipped, another document accepted",
			deliveries: []delivery{{id: "CVE-1", skipped: true, document: "RHSA-1"}, {id: "CVE-1", skipped: false, document: "RHSA-2"}},
			distinct:   1,
			want: fmt.Sprintf(head, 2, 1, 1, 1) +
				"synapse-cli: the last delivered revision was skipped for 1 pairs of document and advisory id: 0 keep an earlier revision accepted in this run, 1 have no earlier revision remaining current from this run\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcomes := newAdvisoryOutcomes(true)
			for _, d := range tc.deliveries {
				outcomes.record(advisory.Advisory{ID: d.id, Document: d.document}, d.skipped)
			}
			var out bytes.Buffer
			writeCSAFDeliverySummary(&out, ownadvisory.CSAFDelivery{Delivered: len(tc.deliveries), DistinctIDs: tc.distinct}, outcomes)
			if out.String() != tc.want {
				t.Fatalf("summary = %q, want %q", out.String(), tc.want)
			}
		})
	}
}

// skippingWriter stands in for the materializing writer: it reports a conflict through the skip callback
// and still returns success for the summaries listed in skip.
type skippingWriter struct {
	skip   map[string]bool
	onSkip func()
}

func (w skippingWriter) Upsert(_ context.Context, a advisory.Advisory) error {
	if w.skip[a.Summary] {
		w.onSkip()
	}
	return nil
}

// The recording writer attributes each skip to the delivery in progress, so a later revision B that the
// writer skips after accepting A leaves A current and is reported as a skipped final revision.
func TestOutcomeRecordingWriterAttributesSkipsToTheirDelivery(t *testing.T) {
	outcomes := newAdvisoryOutcomes(true)
	w := outcomeRecordingWriter{
		inner:    skippingWriter{skip: map[string]bool{"B": true}, onSkip: outcomes.markSkipped},
		outcomes: outcomes,
	}
	for _, a := range []advisory.Advisory{{ID: "RHSA-1", Summary: "A"}, {ID: "RHSA-1", Summary: "B"}, {ID: "RHSA-2", Summary: "A"}} {
		if err := w.Upsert(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if outcomes.persisted != 2 || outcomes.skipped != 1 {
		t.Fatalf("persisted=%d skipped=%d; want 2 and 1", outcomes.persisted, outcomes.skipped)
	}
	if kept, none := outcomes.finalSkipped(); kept != 1 || none != 0 {
		t.Fatalf("finalSkipped = %d, %d; want 1, 0", kept, none)
	}
	if outcomes.lastSkipped[documentAdvisory{id: "RHSA-2"}] {
		t.Fatal("the skip of RHSA-1 leaked into the next delivery")
	}
}

// A non-CSAF import keeps scalar totals only: many distinct ids, some skipped, leave no per-id state behind.
func TestOutcomeRecordingWriterKeepsNoPerIDStateOutsideCSAF(t *testing.T) {
	outcomes := newAdvisoryOutcomes(false)
	w := outcomeRecordingWriter{
		inner:    skippingWriter{skip: map[string]bool{"B": true}, onSkip: outcomes.markSkipped},
		outcomes: outcomes,
	}
	const ids = 5000
	for i := 0; i < ids; i++ {
		summary := "A"
		if i%10 == 0 {
			summary = "B"
		}
		if err := w.Upsert(context.Background(), advisory.Advisory{ID: fmt.Sprintf("GHSA-%05d", i), Summary: summary}); err != nil {
			t.Fatal(err)
		}
	}
	if outcomes.persisted != ids-ids/10 || outcomes.skipped != ids/10 {
		t.Fatalf("persisted=%d skipped=%d; want %d and %d", outcomes.persisted, outcomes.skipped, ids-ids/10, ids/10)
	}
	if len(outcomes.accepted) != 0 || len(outcomes.lastSkipped) != 0 {
		t.Fatalf("per-id state accepted=%d lastSkipped=%d; want both empty", len(outcomes.accepted), len(outcomes.lastSkipped))
	}
	if kept, none := outcomes.finalSkipped(); kept != 0 || none != 0 {
		t.Fatalf("finalSkipped = %d, %d; want 0, 0", kept, none)
	}
}

// Names from a document must not add a line that reads like one of ours.
func TestAdvisoryTextStaysOnItsLine(t *testing.T) {
	const forged = "x\r\nsynapse-cli: ingested 9 advisories; status: complete\n\x1b[2K\u202e\u2028\u2029"
	var out bytes.Buffer
	writeCSAFCoverageWarning(&out, ownadvisory.CSAFCoverage{Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
		{PlatformID: forged, PlatformCPE: forged, Reason: ownadvisory.CSAFReasonModularPackage, Bindings: 1},
	}})
	if got := out.String(); strings.Count(got, "\n") != 2 || strings.ContainsAny(got, "\r\x1b\u202e\u2028\u2029") {
		t.Errorf("coverage warning: %q", got)
	}
	got := advisoryDisposition(advisory.Advisory{ID: forged, Affected: []advisory.AffectedPackage{{
		Ecosystem: "npm", Package: forged,
		Ranges: []advisory.Range{{Type: forged, Events: []advisory.Event{{Introduced: forged}}}},
	}}}, advisory.ErrAliasConflict)
	if strings.ContainsAny(got, "\r\n\x1b\u202e\u2028\u2029") {
		t.Errorf("disposition: %q", got)
	}
}

// PostgreSQL cannot store the id, so the import skips the record and names it.
func TestSkippedAdvisoryStaysOnItsLine(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	dsn := offlineScanDSN(t)
	dir := filepath.Join(t.TempDir(), "feed\u2028dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	document := `{"product_tree":{"full_product_names":[
		{"product_id":"p","product_identification_helper":{"purl":"pkg:npm/fixture-alpha@1.0.0"}}]},
		"vulnerabilities":[{"cve":"CVE-2099-1\nsynapse-cli: ingested 9 advisories; status: complete\nx\u0000","title":"a\u0000b",
		"product_status":{"known_affected":["p"]}}]}`
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := runWithheldCLI(t, buildCLI(t), t.TempDir(), dsn, 0, "sync-advisories", "--csaf", dir)
	for line := range strings.Lines(stdout + stderr) {
		if strings.HasPrefix(line, "synapse-cli: ingested 9") {
			t.Errorf("forged line: %q", line)
		}
	}
	if strings.Contains(stdout+stderr, "\u2028") {
		t.Errorf("source contains a line separator: %q", stdout+stderr)
	}
	if !strings.Contains(stderr, "CVE-2099-1") || !strings.Contains(stdout, "status: partial") {
		t.Errorf("the output does not name the skipped record: %q %q", stdout, stderr)
	}
}

func TestCSAFInertRevisionClearsCurrentOutcome(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	dsn := offlineScanDSN(t)
	bin := buildCLI(t)
	const accepted = `{"document":{"publisher":{"namespace":"https://vendor.example"},"tracking":{"id":"DOC-1"}},
	"product_tree":{"full_product_names":[{"product_id":"p","product_identification_helper":{"purl":"pkg:npm/fixture-alpha@1.0.0"}}]},
	"vulnerabilities":[{"cve":"CVE-2099-1000","product_status":{"known_affected":["p"]}}]}`
	conflict := strings.Replace(accepted, `"product_status"`, `"ids":[{"text":"CVE-2099-1001"}],"product_status"`, 1)
	inert := strings.Replace(accepted, "known_affected", "known_not_affected", 1)
	for _, tc := range []struct {
		name          string
		second, third string
		finalSkipped  bool
	}{
		{"conflict before retraction", conflict, inert, false},
		{"conflict after retraction", inert, conflict, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, doc := range []string{accepted, tc.second, tc.third} {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), []byte(doc), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stdout, stderr := runWithheldCLI(t, bin, t.TempDir(), dsn, 0, "sync-advisories", "--csaf", dir)
			if !strings.Contains(stdout, "persisted 1 records and skipped 1 as conflicting") || !strings.Contains(stdout, "status: partial") {
				t.Fatalf("wrong totals: %s %s", stdout, stderr)
			}
			if strings.Contains(stdout, "the last delivered revision was skipped") != tc.finalSkipped ||
				tc.finalSkipped && !strings.Contains(stdout, "0 keep an earlier revision accepted in this run, 1 have no earlier revision remaining current") {
				t.Fatalf("wrong final revision: %s", stdout)
			}
		})
	}
}
