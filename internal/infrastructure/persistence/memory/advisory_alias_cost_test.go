package memory

import (
	"fmt"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// A snapshot materializes each record separately against one working copy.
// Re-reading a record should not allocate an alias index for the entire copy.
func TestSnapshotAliasLookupIgnoresUnrelatedRecords(t *testing.T) {
	m := NewAdvisoryMaterializer()
	records := []advisory.ObservationRecord{splitWrite{source: "source", id: "OSV-TEST"}.record()}
	measure := func() float64 {
		return testing.AllocsPerRun(5, func() {
			if _, err := m.materializeLocked("", records, true); err != nil {
				t.Fatal(err)
			}
		})
	}
	small := measure()
	for i := range 256 {
		id := fmt.Sprintf("OSV-UNRELATED-%d", i)
		m.canonicals[id] = advisory.Canonical{Advisory: advisory.Advisory{ID: id}}
		m.aliases[id] = id
	}
	large := measure()
	t.Logf("allocations with zero and 256 unrelated aliases: %.0f and %.0f", small, large)
	if large > small+32 {
		t.Fatal("snapshot lookup allocated for unrelated aliases")
	}
}
