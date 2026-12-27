package main

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// displacingWriter simulates rejected deliveries and displacement of a stored observation.
type displacingWriter struct {
	displace map[string]advisory.DisplacedObservation
	reject   map[string]bool
	outcomes *advisoryOutcomes
}

func (w displacingWriter) Upsert(_ context.Context, a advisory.Advisory) error {
	if w.reject[a.Summary] {
		w.outcomes.markSkipped()
	}
	if lost, ok := w.displace[a.Summary]; ok {
		w.outcomes.markDisplaced(&lost)
	}
	return nil
}

func TestOutcomeRecordingWriterCountsDeliveriesAndDisplacements(t *testing.T) {
	a := advisory.Advisory{ID: "A", Summary: "winner"}
	b := advisory.Advisory{ID: "B", Summary: "loser"}
	a2 := advisory.Advisory{ID: "A", Summary: "winner revision"}
	for _, tc := range []struct {
		name                          string
		records                       []advisory.Advisory
		reject                        map[string]bool
		displace                      map[string]advisory.DisplacedObservation
		persisted, skipped, displaced int
		acceptedA, acceptedB          bool
	}{
		{"winner before loser", []advisory.Advisory{a, b}, map[string]bool{"loser": true}, nil, 1, 1, 0, true, false},
		{"loser before winner", []advisory.Advisory{b, a}, nil, map[string]advisory.DisplacedObservation{"winner": {SourceID: "feed", RecordID: "B"}}, 2, 0, 1, true, false},
		{"loser from prior run", []advisory.Advisory{a}, nil, map[string]advisory.DisplacedObservation{"winner": {SourceID: "feed", RecordID: "B"}}, 1, 0, 1, true, false},
		{"same id from another source", []advisory.Advisory{a}, nil, map[string]advisory.DisplacedObservation{"winner": {SourceID: "other", RecordID: "A"}}, 1, 0, 1, true, false},
		{"another source displaces accepted id", []advisory.Advisory{b, a}, nil, map[string]advisory.DisplacedObservation{"winner": {SourceID: "other", RecordID: "B"}}, 2, 0, 1, true, true},
		{"winner revisions", []advisory.Advisory{a, b, a2}, nil, map[string]advisory.DisplacedObservation{"winner revision": {SourceID: "feed", RecordID: "B"}}, 3, 0, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newAdvisoryOutcomes(true)
			o.sourceID = "feed"
			w := outcomeRecordingWriter{inner: displacingWriter{displace: tc.displace, reject: tc.reject, outcomes: o}, outcomes: o}
			for _, record := range tc.records {
				if err := w.Upsert(context.Background(), record); err != nil {
					t.Fatal(err)
				}
			}
			if o.persisted != tc.persisted || o.skipped != tc.skipped || o.displaced != tc.displaced || o.accepted[documentAdvisory{id: "A"}] != tc.acceptedA || o.accepted[documentAdvisory{id: "B"}] != tc.acceptedB {
				t.Fatalf("persisted=%d skipped=%d displaced=%d accepted=%v", o.persisted, o.skipped, o.displaced, o.accepted)
			}
			if tc.name == "loser from prior run" {
				if _, ok := o.lastSkipped[documentAdvisory{id: "B"}]; ok {
					t.Fatal("prior-run record appeared in this run's outcomes")
				}
			}
		})
	}
}

func TestDisplacementChangesEarlierSkippedRevisionSummary(t *testing.T) {
	o := newAdvisoryOutcomes(true)
	o.sourceID = "feed"
	w := outcomeRecordingWriter{
		inner: displacingWriter{
			reject:   map[string]bool{"rejected revision": true},
			displace: map[string]advisory.DisplacedObservation{"winner": {SourceID: "feed", RecordID: "B"}},
			outcomes: o,
		},
		outcomes: o,
	}
	for _, a := range []advisory.Advisory{
		{ID: "B", Summary: "first revision"},
		{ID: "B", Summary: "rejected revision"},
		{ID: "A", Summary: "winner"},
	} {
		if err := w.Upsert(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if kept, none := o.finalSkipped(); kept != 0 || none != 1 {
		t.Fatalf("kept=%d none=%d; displaced earlier revision is no longer current", kept, none)
	}
}

// A displaced record is lost with everything its documents contributed.
func TestDisplacementCoversEveryDocumentOfTheRecord(t *testing.T) {
	o := newAdvisoryOutcomes(true)
	o.sourceID = "feed"
	for _, document := range []string{"RHSA-1", "RHSA-2"} {
		o.record(advisory.Advisory{ID: "B", Document: document}, false)
		o.record(advisory.Advisory{ID: "B", Document: document}, true)
	}
	if kept, none := o.finalSkipped(); kept != 2 || none != 0 {
		t.Fatalf("before: kept=%d none=%d, want 2 and 0", kept, none)
	}
	o.recordDisplacement(&advisory.DisplacedObservation{SourceID: "feed", RecordID: "B",
		Advisory: advisory.Advisory{Documents: []advisory.DocumentAdvisory{{Document: "RHSA-1"}, {Document: "RHSA-2"}}}})
	if kept, none := o.finalSkipped(); kept != 0 || none != 2 {
		t.Fatalf("after: kept=%d none=%d, want 0 and 2", kept, none)
	}
}

// End-to-end CLI verification for criterion 4: importing two records that share an alias for different
// CVEs in either order (A then B vs B then A) yields identical sync disposition, scan findings,
// withheld_advisories notices, source warnings, engine coverage, and --require-complete exit codes across
// the issue's affected packages, an excluded version, and an unrelated package; a later resolving import
// clears the notice and restores complete coverage.
func TestScanSharedAliasImportOrderCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	type orderResult struct {
		stderr   string
		affected withheldScan
		excluded withheldScan
		control  withheldScan
	}
	var results [2]orderResult
	for idx, reverse := range []bool{false, true} {
		dsn := offlineScanDSN(t)
		work := t.TempDir()
		feed1 := filepath.Join(work, "feed-1")
		feed2 := filepath.Join(work, "feed-2")

		// Real lowercase GHSA ids matching the issue table: GHSA-37ch-88jc-xwx2 sorts before GHSA-9wv6-86v2-598j.
		winnerID, loserID := "GHSA-37ch-88jc-xwx2", "GHSA-9wv6-86v2-598j"
		sharedAlias := "GHSA-shared-order-alias"
		writeWinner := func(dir string, aliases []string) {
			writeOSVRecord(t, dir, winnerID, aliases, "path-to-regexp", "0.1.10")
		}
		writeLoser := func(dir string, aliases []string) {
			writeOSVRecord(t, dir, loserID, aliases, "serialize-javascript", "6.0.3")
		}
		if !reverse {
			writeWinner(feed1, []string{"CVE-2099-41001", sharedAlias})
			writeLoser(feed2, []string{"CVE-2099-41002", sharedAlias})
		} else {
			writeLoser(feed1, []string{"CVE-2099-41002", sharedAlias})
			writeWinner(feed2, []string{"CVE-2099-41001", sharedAlias})
		}

		stdout1, stderr1 := runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", feed1)
		if !strings.Contains(stdout1, "status: complete") {
			t.Fatalf("order=%d first import must be complete:\n%s", idx, stdout1)
		}
		stdout2, stderr2 := runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", feed2)
		wantSummary := "ingested 0 advisories, skipped 0 unparseable, 1 conflicting"
		if reverse {
			wantSummary = "ingested 1 advisories, skipped 0 unparseable, 0 conflicting; displaced 1 previously stored"
		}
		if !strings.Contains(stdout2, wantSummary) || !strings.Contains(stdout2, "status: partial") {
			t.Fatalf("order=%d second import must distinguish skips from displacements and report partial:\n%s", idx, stdout2)
		}
		wantStderr := "unresolved advisory " + loserID + ": reason=multiple_cve_identities"
		if !strings.Contains(stderr2, wantStderr) {
			t.Fatalf("order=%d stderr must preserve exact loser id %q:\n%s\n(first: %s)", idx, wantStderr, stderr2, stderr1)
		}

		affected := writeNPMLockProject(t, filepath.Join(work, "affected"), "serialize-javascript", "6.0.2")
		excluded := writeNPMLockProject(t, filepath.Join(work, "excluded"), "serialize-javascript", "6.0.3")
		control := writeNPMLockProject(t, filepath.Join(work, "control"), "minimist", "1.2.6")
		winnerPkg := writeNPMLockProject(t, filepath.Join(work, "winner"), "path-to-regexp", "0.1.7")

		// Winner package gets a real finding and complete coverage in both orders.
		winScan := runWithheldScan(t, bin, work, dsn, winnerPkg, 0)
		if got := winScan.outcome("sca"); got != "completed/complete/" {
			t.Fatalf("order=%d winner pkg outcome = %q, want completed/complete/", idx, got)
		}
		if len(winScan.Vulnerabilities) != 1 || winScan.Vulnerabilities[0].ID != "CVE-2099-41001" {
			t.Fatalf("order=%d winner pkg vulns = %+v, want CVE-2099-41001", idx, winScan.Vulnerabilities)
		}
		if len(winScan.WithheldAdvisories) != 0 {
			t.Fatalf("order=%d winner pkg withheld = %+v, want none", idx, winScan.WithheldAdvisories)
		}

		// Loser affected version gets withheld notice, partial coverage, and fails --require-complete.
		affScan := runWithheldScan(t, bin, work, dsn, affected, 0)
		if got := affScan.outcome("sca"); got != "completed/partial/advisory_withheld" {
			t.Fatalf("order=%d affected outcome = %q, want completed/partial/advisory_withheld", idx, got)
		}
		if len(affScan.WithheldAdvisories) != 1 || affScan.WithheldAdvisories[0].RecordID != loserID || affScan.WithheldAdvisories[0].Relationship != "includes_version" {
			t.Fatalf("order=%d affected notices = %+v", idx, affScan.WithheldAdvisories)
		}
		runWithheldCLI(t, bin, work, dsn, exitGate, withheldScanArgs(affected, "--require-complete")...)

		// Excluded version keeps complete coverage with excludes_version notice; control has no notice.
		excScan := runWithheldScan(t, bin, work, dsn, excluded, 0)
		if got := excScan.outcome("sca"); got != "completed/complete/" {
			t.Fatalf("order=%d excluded outcome = %q, want completed/complete/", idx, got)
		}
		if len(excScan.WithheldAdvisories) != 1 || excScan.WithheldAdvisories[0].Relationship != "excludes_version" {
			t.Fatalf("order=%d excluded notices = %+v", idx, excScan.WithheldAdvisories)
		}
		runWithheldCLI(t, bin, work, dsn, 0, withheldScanArgs(excluded, "--require-complete")...)

		ctrlScan := runWithheldScan(t, bin, work, dsn, control, 0)
		if got := ctrlScan.outcome("sca"); got != "completed/complete/" || len(ctrlScan.WithheldAdvisories) != 0 {
			t.Fatalf("order=%d control scan = %+v", idx, ctrlScan)
		}

		results[idx] = orderResult{stderr: stderr2, affected: affScan, excluded: excScan, control: ctrlScan}

		// Resolving import: remove conflicting alias from loser; notice clears and CVE-2099-41002 is found.
		resolved := filepath.Join(work, "feed-resolved")
		writeLoser(resolved, []string{"CVE-2099-41002"})
		stdoutRes, _ := runWithheldCLI(t, bin, work, dsn, 0, "sync-advisories", resolved)
		if !strings.Contains(stdoutRes, "status: complete") {
			t.Fatalf("order=%d resolving import must be complete:\n%s", idx, stdoutRes)
		}
		after := runWithheldScan(t, bin, work, dsn, affected, 0)
		if got := after.outcome("sca"); got != "completed/complete/" || len(after.WithheldAdvisories) != 0 {
			t.Fatalf("order=%d after resolution: outcome=%q notices=%+v", idx, got, after.WithheldAdvisories)
		}
		if len(after.Vulnerabilities) != 1 || after.Vulnerabilities[0].ID != "CVE-2099-41002" {
			t.Fatalf("order=%d after resolution: vulns=%+v, want CVE-2099-41002", idx, after.Vulnerabilities)
		}
		runWithheldCLI(t, bin, work, dsn, 0, withheldScanArgs(affected, "--require-complete")...)
	}

	if !reflect.DeepEqual(results[0], results[1]) {
		t.Fatalf("A-then-B and B-then-A differed:\nA->B: %+v\nB->A: %+v", results[0], results[1])
	}
}
