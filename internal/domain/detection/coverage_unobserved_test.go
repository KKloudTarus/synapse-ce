package detection

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestUnobservedCoverage(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("x", 3600))
	for _, tc := range []struct {
		name    string
		host    shared.ID
		at      time.Time
		wantErr bool
	}{
		{name: "explicit gap per class", host: "host-1", at: at},
		{name: "missing host", host: "", at: at, wantErr: true},
		{name: "missing time", host: "host-1", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := UnobservedCoverage(tc.host, tc.at)
			if tc.wantErr {
				if !errors.Is(err, shared.ErrValidation) {
					t.Fatalf("err = %v, want validation error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(Classes()) {
				t.Fatalf("records = %d, want %d", len(got), len(Classes()))
			}
			for i, c := range got {
				if err := c.Validate(); err != nil {
					t.Fatalf("record %d invalid: %v", i, err)
				}
				if c.Class != Classes()[i] || c.Observing() || !c.IsObservationGap() || c.Reason != ReasonCoverageUnobserved ||
					!c.Since.Equal(at) || c.Since.Location() != time.UTC || c.HostID != tc.host {
					t.Fatalf("record %d = %+v", i, c)
				}
			}
			roll, err := NewHostCoverage(tc.host, got)
			if err != nil || roll.FullyObserved() || len(roll.Gaps()) != len(Classes()) {
				t.Fatalf("roll-up = %+v, %v; want every class a gap", roll, err)
			}
		})
	}
}
