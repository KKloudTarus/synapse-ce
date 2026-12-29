package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestAdvisoryDisposition(t *testing.T) {
	twoCVEs := advisory.Advisory{ID: "GHSA-CCCC-CCCC-CCCC", Aliases: []string{"CVE-2099-0002", "CVE-2099-0001"},
		Affected: []advisory.AffectedPackage{
			{Ecosystem: "npm", Package: "zeta", Ranges: []advisory.Range{{Type: "semver", Events: []advisory.Event{{Introduced: "0"}, {LastAffected: "0.9.0"}}}}},
			{Ecosystem: "npm", Package: "fixture-pkg", Ranges: []advisory.Range{
				{Type: "SEMVER", Events: []advisory.Event{{Introduced: "4.0.0"}, {Fixed: "4.1.0"}}},
				{Type: "SEMVER", Events: []advisory.Event{{Introduced: "3.0.0"}, {Fixed: "3.1.0"}}},
			}},
		}}
	_, mergeErr := advisory.Merge([]advisory.Observation{{SourceType: "osv", SourceID: "s", RecordID: twoCVEs.ID, Advisory: twoCVEs}})
	for _, tc := range []struct {
		name   string
		record advisory.Advisory
		cause  error
		want   string
	}{
		{
			name: "classified conflict keeps every distinct range", record: twoCVEs, cause: fmt.Errorf("merge: %w", mergeErr),
			want: "unresolved advisory GHSA-CCCC-CCCC-CCCC: reason=multiple_cve_identities identities=CVE-2099-0001,CVE-2099-0002,GHSA-CCCC-CCCC-CCCC " +
				"ranges=npm/fixture-pkg[SEMVER introduced=3.0.0 fixed=3.1.0; SEMVER introduced=4.0.0 fixed=4.1.0] npm/zeta[SEMVER introduced=0 last_affected=0.9.0]",
		},
		{
			name: "bare alias conflict", record: advisory.Advisory{ID: "OSV-1", Aliases: []string{"osv-2"}}, cause: advisory.ErrAliasConflict,
			want: "unresolved advisory OSV-1: reason=alias_conflict identities=OSV-1,OSV-2 ranges=none",
		},
		{
			name:   "fixed version without ranges",
			record: advisory.Advisory{ID: "OSV-3", Affected: []advisory.AffectedPackage{{Ecosystem: "PyPI", Package: "p", FixedVersion: "2.0"}}},
			cause:  shared.ErrValidation,
			want:   "unresolved advisory OSV-3: reason=invalid_record identities=OSV-3 ranges=PyPI/p[fixed=2.0]",
		},
		{name: "duplicate", record: advisory.Advisory{ID: "OSV-4"}, cause: shared.ErrConflict, want: "unresolved advisory OSV-4: reason=duplicate_record identities=OSV-4 ranges=none"},
		{name: "other", record: advisory.Advisory{ID: "OSV-5"}, cause: errors.New("x"), want: "unresolved advisory OSV-5: reason=unclassified identities=OSV-5 ranges=none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := advisoryDisposition(tc.record, tc.cause); got != tc.want {
				t.Fatalf("disposition =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// The disposition must not depend on the order a feed lists packages or ranges.
func TestAdvisoryDispositionIsOrderIndependent(t *testing.T) {
	a := advisory.Advisory{ID: "OSV-6", Affected: []advisory.AffectedPackage{
		{Ecosystem: "npm", Package: "b", Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "2"}}}, {Type: "SEMVER", Events: []advisory.Event{{Introduced: "1"}}}}},
		{Ecosystem: "npm", Package: "a"},
	}}
	b := advisory.Advisory{ID: "OSV-6", Affected: []advisory.AffectedPackage{a.Affected[1],
		{Ecosystem: "npm", Package: "b", Ranges: []advisory.Range{a.Affected[0].Ranges[1], a.Affected[0].Ranges[0]}}}}
	if advisoryDisposition(a, advisory.ErrAliasConflict) != advisoryDisposition(b, advisory.ErrAliasConflict) {
		t.Fatalf("disposition changed with input order:\n%s\n%s", advisoryDisposition(a, advisory.ErrAliasConflict), advisoryDisposition(b, advisory.ErrAliasConflict))
	}
}

func TestAdvisorySyncSummaryStatus(t *testing.T) {
	for _, tc := range []struct {
		ingested, unparseable, unresolved, displaced int
		unassociated                                 bool
		want                                         string
	}{
		{ingested: 1, displaced: 1, want: "synapse-cli: ingested 1 advisories, skipped 0 unparseable, 0 conflicting; displaced 1 previously stored (from dump); status: partial"},
		{ingested: 3, want: "synapse-cli: ingested 3 advisories, skipped 0 unparseable, 0 conflicting (from dump); status: complete"},
		{ingested: 4, unassociated: true, want: "synapse-cli: ingested 4 advisories, skipped 0 unparseable, 0 conflicting (from dump); status: partial"},
		{ingested: 2, unresolved: 1, want: "synapse-cli: ingested 2 advisories, skipped 0 unparseable, 1 conflicting (from dump); status: partial"},
		{ingested: 2, unparseable: 1, want: "synapse-cli: ingested 2 advisories, skipped 1 unparseable, 0 conflicting (from dump); status: partial"},
	} {
		if got := advisorySyncSummary(tc.ingested, tc.unparseable, tc.unresolved, tc.displaced, tc.unassociated, "dump"); got != tc.want {
			t.Fatalf("summary = %q, want %q", got, tc.want)
		}
	}
}

func TestAdvisorySyncSummarySourceStaysOnItsLine(t *testing.T) {
	got := advisorySyncSummary(1, 0, 0, 0, true, "CSAF dir a\r\nb\u2028c")
	if got != "synapse-cli: ingested 1 advisories, skipped 0 unparseable, 0 conflicting (from CSAF dir abc); status: partial" {
		t.Errorf("summary: %q", got)
	}
}

func TestAdvisoryDispositionBoundsInvalidRecord(t *testing.T) {
	const secret = "https://vendor.example/file?token=private"
	cause := fmt.Errorf("%w: %w", shared.ErrValidation, advisory.ErrUnstorableText)
	for _, id := range []string{"CVE-2099-0001", "CVE-2099-0001\x00" + secret, secret, strings.Repeat("x", 20_000), "bad\xffid"} {
		a := advisory.Advisory{ID: id, Aliases: []string{secret}, Affected: []advisory.AffectedPackage{{Package: secret, FixedVersion: strings.Repeat("x", 20_000)}}}
		got := advisoryDisposition(a, cause)
		if len(got) > 256 || !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n\x00\uFFFD") || strings.Contains(got, "private") || !strings.Contains(got, "reason=invalid_record") || strings.HasPrefix(id, "CVE-") && !strings.Contains(got, "CVE-2099-0001") {
			t.Errorf("invalid disposition (%d bytes): %.120q", len(got), got)
		}
	}
}
