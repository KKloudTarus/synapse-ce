package main

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// displacingWriter simulates MaterializingAdvisoryWriter when a later winner displaces an earlier loser
// by calling onSkip with the displaced loser's advisory while Upsert of the winner returns nil.
type displacingWriter struct {
	displace map[string]advisory.Advisory // incoming summary -> displaced advisory
	reject   map[string]bool              // incoming summary -> reject incoming advisory
	onSkip   func(advisory.Advisory)
}

func (w displacingWriter) Upsert(_ context.Context, a advisory.Advisory) error {
	if w.reject[a.Summary] {
		w.onSkip(a)
		return nil
	}
	if lost, ok := w.displace[a.Summary]; ok {
		w.onSkip(lost)
	}
	return nil
}

// In a CSAF import, a later winner that displaces an earlier loser must leave the winner accepted and
// attribute the skip to the displaced loser, giving the same counts and finalSkipped breakdown in both
// import orders (including when the winner already had an earlier revision accepted in the same run).
func TestOutcomeRecordingWriterAttributesDisplacementToLoser(t *testing.T) {
	a := advisory.Advisory{ID: "RHSA-2099:0001", Summary: "A"}
	b := advisory.Advisory{ID: "RHSA-2099:0002", Summary: "B"}

	runOrder := func(records []advisory.Advisory, reject, displace map[string]advisory.Advisory) (persisted, skipped, kept, none int, acc, ls map[string]bool) {
		outcomes := newAdvisoryOutcomes(true)
		rejectFlags := map[string]bool{}
		for k := range reject {
			rejectFlags[k] = true
		}
		w := outcomeRecordingWriter{
			inner: displacingWriter{
				reject:   rejectFlags,
				displace: displace,
				onSkip:   func(skipped advisory.Advisory) { outcomes.markSkippedFor(skipped.ID) },
			},
			outcomes: outcomes,
		}
		for _, rec := range records {
			if err := w.Upsert(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
		}
		kept, none = outcomes.finalSkipped()
		return outcomes.persisted, outcomes.skipped, kept, none, outcomes.accepted, outcomes.lastSkipped
	}

	p1, s1, k1, n1, acc1, ls1 := runOrder([]advisory.Advisory{a, b}, map[string]advisory.Advisory{"B": b}, nil)
	p2, s2, k2, n2, acc2, ls2 := runOrder([]advisory.Advisory{b, a}, nil, map[string]advisory.Advisory{"A": b})
	if p1 != 1 || s1 != 1 || k1 != 0 || n1 != 1 {
		t.Fatalf("A then B: persisted=%d skipped=%d kept=%d none=%d; want 1,1,0,1", p1, s1, k1, n1)
	}
	if p2 != p1 || s2 != s1 || k2 != k1 || n2 != n1 || !reflect.DeepEqual(acc2, acc1) || !reflect.DeepEqual(ls2, ls1) {
		t.Fatalf("B then A differed from A then B:\n  persisted=%d/%d skipped=%d/%d kept=%d/%d none=%d/%d\n  accepted=%v/%v lastSkipped=%v/%v",
			p2, p1, s2, s1, k2, k1, n2, n1, acc2, acc1, ls2, ls1)
	}

	// Winner A accepted at rev 1, then loser B accepted, then winner A rev 2 displaces B:
	// A stays accepted (not "keptEarlier" skipped), and B is reported as noneAccepted=1.
	a1 := advisory.Advisory{ID: "RHSA-2099:0001", Summary: "A1"}
	a2 := advisory.Advisory{ID: "RHSA-2099:0001", Summary: "A2"}
	p3, s3, k3, n3, acc3, ls3 := runOrder([]advisory.Advisory{a1, b, a2}, nil, map[string]advisory.Advisory{"A2": b})
	if p3 != 2 || s3 != 1 || k3 != 0 || n3 != 1 || !acc3[a.ID] || acc3[b.ID] || ls3[a.ID] || !ls3[b.ID] {
		t.Fatalf("A1,B,A2: persisted=%d skipped=%d kept=%d none=%d accepted=%v lastSkipped=%v", p3, s3, k3, n3, acc3, ls3)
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
		if !strings.Contains(stdout2, "1 conflicting") || !strings.Contains(stdout2, "status: partial") {
			t.Fatalf("order=%d second import must report 1 conflicting / partial:\n%s", idx, stdout2)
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
