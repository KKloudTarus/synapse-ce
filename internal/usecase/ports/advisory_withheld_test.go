package ports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// A displacement can name every alias in a group of documents. The store
// must keep that evidence once, even if the first document is later resolved.
func TestDisplacedDocumentsShareConflictEvidence(t *testing.T) {
	measure := func(n int) int {
		t.Helper()
		var docs []advisory.Advisory
		ids := []string{"CVE-2099-0001"}
		for i := range n {
			alias := fmt.Sprintf("GHSA-2222-2222-%04d", i)
			ids = append(ids, alias)
			docs = append(docs, advisory.Advisory{ID: ids[0], Document: fmt.Sprintf("RHSA-%04d", i), Aliases: []string{alias}})
		}
		// The other record's identity is absent from all the document bodies.
		const other = "OTHER-CONFLICT-RECORD"
		ids = append(ids, other)
		row := WithheldAdvisory{}.JoinDocuments(WithheldAdvisory{
			Advisory: advisory.JoinAll(docs), Reason: "shared", Identities: ids,
		})
		restore := func(row WithheldAdvisory) (WithheldAdvisory, int) {
			t.Helper()
			payload, err := json.Marshal(row.Advisory)
			if err != nil {
				t.Fatal(err)
			}
			if copies := bytes.Count(payload, []byte(other)); copies != 1 {
				t.Errorf("%d documents: stored shared identity %d times", n, copies)
			}
			row.Advisory = advisory.Advisory{}
			if err := json.Unmarshal(payload, &row.Advisory); err != nil {
				t.Fatal(err)
			}
			return row, len(payload)
		}
		row, size := restore(row)
		row = row.JoinDocuments(WithheldAdvisory{Advisory: docs[0], Reason: "replaced", Identities: []string{"REPLACEMENT"}})
		row, _ = restore(row)
		if row.Reason != "replaced, shared" || !slices.Contains(row.Identities, other) {
			t.Fatalf("replaced: %s %v", row.Reason, row.Identities)
		}
		for _, doc := range docs[1:] {
			var left bool
			row, left = row.WithoutDocument(doc.Document)
			if !left {
				t.Fatal("lost replacement")
			}
		}
		if row.Reason != "replaced" || !slices.Equal(row.Identities, []string{"REPLACEMENT"}) {
			t.Fatalf("after resolution: %s %v", row.Reason, row.Identities)
		}
		return size
	}
	small, large := measure(16), measure(64)
	t.Logf("serialized bytes for 16 and 64 documents: %d, %d", small, large)
	if large > 5*small {
		t.Errorf("shared conflict grew from %d to %d bytes", small, large)
	}
}

// A displaced record carries the accepted revision of each document. A revision that was refused later is newer.
func TestDisplacementKeepsWithheldDocuments(t *testing.T) {
	from := func(document, pkg string) advisory.Advisory {
		return advisory.Advisory{ID: "CVE-2099-0001", Document: document, Affected: []advisory.AffectedPackage{{Ecosystem: "Go", Package: pkg}}}
	}
	refused := WithheldAdvisory{}.JoinDocuments(WithheldAdvisory{Advisory: from("RHSA-1", "newer"), Reason: "refused", Identities: []string{"A"}})
	for _, tc := range []struct {
		name       string
		displaced  []advisory.Advisory
		packages   []string
		reason     string
		identities []string
	}{
		{"with another document", []advisory.Advisory{from("RHSA-1", "older"), from("RHSA-2", "second")}, []string{"newer", "second"}, "displaced, refused", []string{"A", "B"}},
		{"only the same document", []advisory.Advisory{from("RHSA-1", "older")}, []string{"newer"}, "refused", []string{"A"}},
	} {
		joined := advisory.JoinAll(tc.displaced)
		joined.Document = ""
		got := refused.JoinDocuments(WithheldAdvisory{Advisory: joined, Reason: "displaced", Identities: []string{"B"}})
		var packages []string
		for _, affected := range got.Advisory.Affected {
			packages = append(packages, affected.Package)
		}
		slices.Sort(packages)
		if !slices.Equal(packages, tc.packages) || got.Reason != tc.reason || !slices.Equal(got.Identities, tc.identities) {
			t.Errorf("%s: %v %s %v", tc.name, packages, got.Reason, got.Identities)
		}
	}
}

// A signed revision that is withheld keeps its own date. The later date of an unsigned one would count as signed, and the
// next signed revisions would be left out without a trace.
func TestWithheldSignedRevisionKeepsItsDate(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2099, 1, n, 0, 0, 0, 0, time.UTC) }
	withheld := func(n int, signed bool) WithheldAdvisory {
		a := advisory.Advisory{ID: "CVE-2099-0001", Summary: "s", Document: "D", DocumentReleased: day(n)}
		a.Documents = []advisory.DocumentAdvisory{{Document: "D", Released: day(n), SignatureVerified: signed}}
		return WithheldAdvisory{Reason: "refused", Advisory: a}
	}
	for _, tc := range []struct {
		stored, incoming bool // signatures of the revisions of day 20 and day 10
		want             int
	}{{false, true, 10}, {true, true, 20}, {false, false, 20}} {
		got := WithheldAdvisory{}.JoinDocuments(withheld(20, tc.stored)).JoinDocuments(withheld(10, tc.incoming)).Advisory.Documents
		if len(got) != 1 || !got[0].Released.Equal(day(tc.want)) || got[0].SignatureVerified != tc.incoming {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
	displaced := withheld(20, false)
	displaced.Advisory.Document = ""
	if got := (WithheldAdvisory{}).JoinDocuments(withheld(10, true)).JoinDocuments(displaced).Advisory.Documents; len(got) != 1 || !got[0].Released.Equal(day(10)) || !got[0].SignatureVerified {
		t.Errorf("displaced: %+v", got)
	}
}
