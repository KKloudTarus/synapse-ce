package ownadvisory

import (
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// An incomplete delivery may be refused only at write time, after the
// membership read. Its date must then leave room for an older clean copy.
func TestCSAFIncompleteDeliveryOrder(t *testing.T) {
	const cve, doc = "CVE-2099-0001", `"n" "r"`
	for _, tc := range []struct {
		name, stored, listed string
		refused              bool
	}{
		{"legacy lower case", strings.ToLower(cve), cve, true},
		{"new lower case", cve, strings.ToLower(cve), true},
		{"empty index", "", cve, true},
		{"new record", "", cve, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var prev advisory.DocumentRecords
			if tc.stored != "" {
				prev = recordsOf(doc, 1, tc.stored)
			}
			rev := NewCSAFRevisions(prev)
			input := []byte(revisionDocument("n", "r", 3, tc.listed, cve))
			items, err := ParseCSAF([]byte(revisionDocument("n", "r", 3, tc.listed)))
			if err != nil || len(items) != 1 {
				t.Fatal(err)
			}
			bad := advisory.Advisory{ID: cve, Document: doc, Affected: damagedAffected()}
			listed, _, _ := rev.PrepareRevision(input, append(items, bad), true)
			if len(listed) != 2 {
				t.Fatalf("got %d deliveries", len(listed))
			}
			if tc.stored != "" && listed[0].ID != tc.stored {
				t.Fatalf("delivery has key %q, want %q", listed[0].ID, tc.stored)
			}
			var current advisory.Advisory
			if tc.refused {
				current = advisory.Advisory{ID: cve, Documents: []advisory.DocumentAdvisory{{Document: doc}}}
			}
			if err := current.CheckReplacement(listed[0]); errors.Is(err, advisory.ErrUnstorableText) != tc.refused {
				t.Fatal(err)
			}
			clean := []byte(revisionDocument("n", "r", 2, cve))
			items, err = ParseCSAF(clean)
			if err != nil {
				t.Fatal(err)
			}
			listed, _, _ = rev.PrepareRevision(clean, items, true)
			if (len(listed) == 1) != tc.refused {
				t.Errorf("refused=%t, got %d clean deliveries", tc.refused, len(listed))
			}
		})
	}
}
