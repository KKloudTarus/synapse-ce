package postgres

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func documentAdvisory(document, cve, ecosystem, pkg string, aliases ...string) advisory.Advisory {
	return advisory.Advisory{ID: cve, Document: document, Aliases: aliases, Affected: []advisory.AffectedPackage{{
		Ecosystem: ecosystem, Package: pkg,
		Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2"}}}},
	}}}
}

// documentCVE returns a CVE id that no other run uses. The digits of the suffix are hexadecimal.
func documentCVE(suffix string) string {
	digits := []byte("CVE-2099-")
	for _, c := range []byte(suffix) {
		digits = append(digits, '0'+c%10)
	}
	return string(digits)
}

func TestDocumentsOfOneAdvisoryAddUp(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	repo := NewAdvisoryRepository(pool)
	pkg, cve := "kernel-"+suffix, documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "documents-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	upsert := func(a advisory.Advisory) {
		t.Helper()
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, want map[string]int) {
		t.Helper()
		for ecosystem, count := range want {
			if got, err := repo.ByPackage(ctx, ecosystem, pkg); err != nil || len(got) != count {
				t.Errorf("%s: %s has %d advisories, want %d (err=%v)", step, ecosystem, len(got), count, err)
			}
		}
	}
	upsert(documentAdvisory("", cve, "Red Hat:8.8", pkg)) // as an earlier version stored it
	upsert(documentAdvisory("RHSA-1", cve, "Red Hat:9.9", pkg))
	upsert(documentAdvisory("RHSA-2", cve, "Red Hat:10.3", pkg))
	check("two documents", map[string]int{"Red Hat:8.8": 0, "Red Hat:9.9": 1, "Red Hat:10.3": 1})
	upsert(documentAdvisory("RHSA-1", cve, "Red Hat:9.8", pkg))
	check("a revision", map[string]int{"Red Hat:9.8": 1, "Red Hat:9.9": 0, "Red Hat:10.3": 1})

	count := func() (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM advisory_observations WHERE source_id=$1`, "documents-"+suffix).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	upsert(documentAdvisory("RHSA-2", cve, "Red Hat:10.3", pkg))
	if after := count(); after != before {
		t.Errorf("an unchanged document added %d observations", after-before)
	}
}

func TestConcurrentDocumentsOfOneAdvisoryAddUp(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg, cve := "kernel-"+suffix, documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "concurrent-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	releases := []string{"9.2", "9.4", "9.6", "9.8", "10.0", "10.2"}
	errs := make([]error, len(releases))
	var wait sync.WaitGroup
	for i, release := range releases {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errs[i] = writer.Upsert(ctx, documentAdvisory("RHSA-"+release, cve, "Red Hat:"+release, pkg))
		}()
	}
	wait.Wait()
	repo := NewAdvisoryRepository(pool)
	for i, release := range releases {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if got, err := repo.ByPackage(ctx, "Red Hat:"+release, pkg); err != nil || len(got) != 1 {
			t.Errorf("release %s has %d advisories (err=%v)", release, len(got), err)
		}
	}
}

func TestAcceptedDocumentLeavesOthersWithheld(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	repo := NewAdvisoryRepository(pool)
	pkg, cve := "kernel-"+suffix, documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "partial-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name     string
		advisory advisory.Advisory
		want     map[string]int
	}{
		{"first withheld", documentAdvisory("RHSA-1", cve, "Red Hat:9.9", pkg, "CVE-2098-0002"), map[string]int{"Red Hat:9.9": 1}},
		{"second withheld", documentAdvisory("RHSA-2", cve, "Red Hat:10.3", pkg, "CVE-2098-0003"), map[string]int{"Red Hat:9.9": 1, "Red Hat:10.3": 1}},
		{"another accepted", documentAdvisory("RHSA-3", cve, "Red Hat:9.4", pkg), map[string]int{"Red Hat:9.4": 0, "Red Hat:9.9": 1, "Red Hat:10.3": 1}},
		{"first accepted", documentAdvisory("RHSA-1", cve, "Red Hat:9.9", pkg), map[string]int{"Red Hat:9.9": 0, "Red Hat:10.3": 1}},
		{"second accepted", documentAdvisory("RHSA-2", cve, "Red Hat:10.3", pkg), map[string]int{"Red Hat:9.9": 0, "Red Hat:10.3": 0}},
	} {
		if err := writer.Upsert(ctx, step.advisory); err != nil {
			t.Fatal(err)
		}
		for ecosystem, count := range step.want {
			got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: pkg}})
			if err != nil || len(got) != count {
				t.Errorf("%s: %s has %d withheld, want %d (err=%v)", step.name, ecosystem, len(got), count, err)
			}
		}
	}
}

func TestConcurrentWithheldDocumentsAddUp(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	repo := NewAdvisoryRepository(pool)
	releases := []string{"9.2", "9.4", "9.6", "9.8", "10.0", "10.2"}
	for round := range 20 { // one round can pass without the lock
		pkg, cve := fmt.Sprintf("kernel-%d-%s", round, suffix), documentCVE(suffix)
		writer, err := NewMaterializingAdvisoryWriter(ctx, pool, fmt.Sprintf("race-%d-%s", round, suffix), "feed", "csaf", nil)
		if err != nil {
			t.Fatal(err)
		}
		errs := make([]error, len(releases))
		var wait sync.WaitGroup
		for i, release := range releases {
			wait.Add(1)
			go func() {
				defer wait.Done()
				errs[i] = writer.Upsert(ctx, documentAdvisory("RHSA-"+release, cve, "Red Hat:"+release, pkg, "CVE-2098-0002"))
			}()
		}
		wait.Wait()
		for i, release := range releases {
			if errs[i] != nil {
				t.Fatal(errs[i])
			}
			if got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Red Hat:" + release, Package: pkg}}); err != nil || len(got) != 1 {
				t.Fatalf("round %d: release %s has %d withheld (err=%v)", round, release, len(got), err)
			}
		}
	}
}

func TestRetractDocument(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	repo := NewAdvisoryRepository(pool)
	pkg, cve, source := "kernel-"+suffix, documentCVE(suffix), "retract-"+suffix
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, source, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	counts := func() (matchable, withheld, rows int) {
		t.Helper()
		for _, release := range []string{"9.2", "9.4", "9.6"} {
			got, err := repo.ByPackage(ctx, "Red Hat:"+release, pkg)
			must(err)
			matchable += len(got)
			held, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Red Hat:" + release, Package: pkg}})
			must(err)
			withheld += len(held)
		}
		must(pool.QueryRow(ctx, `SELECT count(*) FROM advisory_observations WHERE source_id=$1`, source).Scan(&rows))
		return matchable, withheld, rows
	}
	must(writer.RetractDocument(ctx, cve, "RHSA-1"))
	if _, _, rows := counts(); rows != 0 {
		t.Errorf("a document that contributed nothing wrote %d rows", rows)
	}
	must(writer.Upsert(ctx, documentAdvisory("RHSA-1", cve, "Red Hat:9.2", pkg)))
	must(writer.Upsert(ctx, documentAdvisory("RHSA-2", cve, "Red Hat:9.4", pkg)))
	must(writer.Upsert(ctx, documentAdvisory("RHSA-3", cve, "Red Hat:9.6", pkg, "CVE-2098-0002")))
	if matchable, withheld, _ := counts(); matchable != 2 || withheld != 1 {
		t.Fatalf("matchable=%d withheld=%d, want 2 and 1", matchable, withheld)
	}
	must(writer.RetractDocument(ctx, cve, "RHSA-1"))
	must(writer.RetractDocument(ctx, cve, "RHSA-3"))
	if matchable, withheld, _ := counts(); matchable != 1 || withheld != 0 {
		t.Errorf("matchable=%d withheld=%d, want 1 and 0", matchable, withheld)
	}
}

// The stored observation counts as verified only if every document in it does.
func TestJoinedObservationSignature(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg, cve, source := "kernel-"+suffix, documentCVE(suffix), "signature-"+suffix
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	if _, err := NewMaterializingAdvisoryWriter(ctx, pool, source, "feed", "csaf", nil); err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct {
		document       string
		verified, want bool
	}{{"RHSA-1", false, false}, {"RHSA-2", true, false}, {"RHSA-1", true, true}} {
		if _, err := NewAdvisoryMaterializer(pool).Materialize(ctx, []advisory.ObservationRecord{{Observation: advisory.Observation{
			SourceType: "csaf", SourceID: source, RecordID: cve, Status: advisory.StatusActive, SignatureVerified: step.verified,
			Advisory: documentAdvisory(step.document, cve, "Red Hat:"+step.document, pkg),
		}}}); err != nil {
			t.Fatal(err)
		}
		var got bool
		if err := pool.QueryRow(ctx, `SELECT COALESCE((normalized_payload->>'SignatureVerified')::boolean, FALSE)
			FROM advisory_observations WHERE source_id=$1 AND is_current`, source).Scan(&got); err != nil || got != step.want {
			t.Errorf("step %d: verified = %v, want %v (err=%v)", i, got, step.want, err)
		}
	}
}

// A pre-upgrade record has no document identity. The first revision replaces
// its contribution even if the revision no longer names a matchable package.
func TestRetractDocumentAfterUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, document string
		withheld       bool
		want           int
	}{
		{"legacy accepted", "", false, 0},
		{"legacy withheld", "", true, 0},
		{"another accepted document", "RHSA-2", false, 1},
		{"another withheld document", "RHSA-2", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, suffix := withheldTestPool(t)
			ctx := context.Background()
			pkg, cve, source := "kernel-"+suffix, documentCVE(suffix), "upgrade-"+suffix
			t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM advisories WHERE id=$1", cve) })
			writer, err := NewMaterializingAdvisoryWriter(ctx, pool, source, "feed", "csaf", nil)
			if err != nil {
				t.Fatal(err)
			}
			const ecosystem = "Red Hat:8.8"
			repo := NewAdvisoryRepository(pool)
			check := func(want int) {
				t.Helper()
				matches, err := repo.ByPackage(ctx, ecosystem, pkg)
				if err != nil {
					t.Fatal(err)
				}
				held, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: pkg}})
				if err != nil {
					t.Fatal(err)
				}
				if len(matches)+len(held) != want || tc.withheld && len(matches) > 0 || !tc.withheld && len(held) > 0 {
					t.Fatalf("matchable=%d withheld=%d, want %d (withheld=%t)", len(matches), len(held), want, tc.withheld)
				}
			}
			a := documentAdvisory(tc.document, cve, ecosystem, pkg)
			if tc.withheld {
				a.Aliases = []string{"CVE-2098-0002"}
			}
			if err := writer.Upsert(ctx, a); err != nil {
				t.Fatal(err)
			}
			check(1)
			if err := writer.RetractDocument(ctx, cve, "RHSA-1"); err != nil {
				t.Fatal(err)
			}
			check(tc.want)
		})
	}
}

func TestDisplacementKeepsNewerWithheldRevision(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg, shared, loser := "kernel-"+suffix, "SHARED-"+suffix, documentCVE(suffix)
	winner := strings.Replace(loser, "CVE-2099-", "CVE-2097-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, []string{loser, winner})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "displaced-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []advisory.Advisory{
		documentAdvisory("RHSA-1", loser, "Red Hat:9.2", pkg, shared),
		documentAdvisory("RHSA-2", loser, "Red Hat:9.4", pkg),
		documentAdvisory("RHSA-1", loser, "Red Hat:9.6", pkg, shared, "CVE-2098-0003"), // refused
		documentAdvisory("RHSA-3", winner, "Red Hat:9.8", pkg, shared),                 // displaces the record
	} {
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewAdvisoryRepository(pool)
	for ecosystem, want := range map[string]int{"Red Hat:9.2": 0, "Red Hat:9.4": 1, "Red Hat:9.6": 1, "Red Hat:9.8": 0} {
		if got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: pkg}}); err != nil || len(got) != want {
			t.Errorf("%s has %d withheld, want %d (err=%v)", ecosystem, len(got), want, err)
		}
	}
}

func TestLegacyDisplacementKeepsNewerWithheldDocument(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg, shared, loser := "kernel-"+suffix, "SHARED-"+suffix, documentCVE(suffix)
	winner := strings.Replace(loser, "CVE-2099-", "CVE-2097-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, []string{loser, winner})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "legacy-displaced-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	upsert := func(a advisory.Advisory) {
		t.Helper()
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewAdvisoryRepository(pool)
	read := func(release string) ports.WithheldAdvisory {
		t.Helper()
		got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: release, Package: pkg}})
		if err != nil || len(got) != 1 || len(got[0].Advisory.Affected) != 1 {
			t.Fatalf("withheld for %s = %+v, err=%v", release, got, err)
		}
		return got[0]
	}
	upsert(documentAdvisory("", loser, "Red Hat:9.2", pkg, shared))
	upsert(documentAdvisory("RHSA-1", loser, "Red Hat:9.6", pkg, shared, "CVE-2098-0003"))
	before := read("Red Hat:9.6")
	upsert(documentAdvisory("RHSA-3", winner, "Red Hat:9.8", pkg, shared))
	if after := read("Red Hat:9.6"); !reflect.DeepEqual(before, after) {
		t.Fatalf("displacement changed conflict: before=%+v after=%+v", before, after)
	}
	// A later whole-record refusal is a replacement, not a displacement.
	upsert(documentAdvisory("", loser, "Red Hat:9.9", pkg, "CVE-2098-0004"))
	if got := read("Red Hat:9.9"); len(got.Advisory.Documents) != 0 {
		t.Errorf("expected whole record: %+v", got)
	}
}

// The same holds for a source without documents.
func TestDisplacementKeepsNewerWithheldRecord(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg, shared, loser := "kernel-"+suffix, "SHARED-"+suffix, documentCVE(suffix)
	winner := strings.Replace(loser, "CVE-2099-", "CVE-2097-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, []string{loser, winner})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "displaced-record-"+suffix, "feed", "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []advisory.Advisory{
		documentAdvisory("", loser, "Red Hat:9.2", pkg, shared),
		documentAdvisory("", loser, "Red Hat:9.6", pkg, shared, "CVE-2098-0003"), // refused
		documentAdvisory("", winner, "Red Hat:9.8", pkg, shared),                 // displaces the first
	} {
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for ecosystem, want := range map[string]int{"Red Hat:9.2": 0, "Red Hat:9.6": 1, "Red Hat:9.8": 0} {
		if got, err := NewAdvisoryRepository(pool).WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: pkg}}); err != nil || len(got) != want {
			t.Errorf("%s has %d withheld, want %d (err=%v)", ecosystem, len(got), want, err)
		}
	}
}
