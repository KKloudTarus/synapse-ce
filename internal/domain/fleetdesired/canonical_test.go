package fleetdesired

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// canonicalCapabilities must accept exactly the sets NormalizeCapabilities returns unchanged and
// without error, so Validate keeps its verdicts and error messages.
func TestCanonicalCapabilitiesMatchesNormalize(t *testing.T) {
	agrees := func(caps []string) bool {
		normalized, err := NormalizeCapabilities(caps)
		want := err == nil && len(normalized) > 0 && slices.Equal(normalized, caps)
		return canonicalCapabilities(caps) == want
	}
	tooMany := make([]string, MaxCapabilities+1)
	exactly := make([]string, MaxCapabilities)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("cap-%03d", i)
	}
	copy(exactly, tooMany)
	fixed := [][]string{
		nil, {}, {""}, {"process"}, {"network", "process"}, {"process", "network"}, {"process", "process"},
		{" process"}, {"process "}, {"pro\x07cess"}, {"\xff"}, {strings.Repeat("a", MaxCapabilityLen)},
		{strings.Repeat("a", MaxCapabilityLen+1)}, {"", "process"}, {" process"}, {"Z", "a"}, {"a", "Z"},
		exactly, tooMany,
	}
	for _, caps := range fixed {
		if !agrees(caps) {
			t.Fatalf("canonicalCapabilities(%q) disagrees with NormalizeCapabilities", caps)
		}
	}
	alphabet := []string{"", " ", "a", "b", "B", "\t", "\x00", "\xff", "é", " ", "-"}
	r := rand.New(rand.NewPCG(1, 2))
	for range 20_000 {
		caps := make([]string, r.IntN(6))
		for i := range caps {
			var b strings.Builder
			for range r.IntN(4) {
				b.WriteString(alphabet[r.IntN(len(alphabet))])
			}
			caps[i] = b.String()
		}
		if r.IntN(2) == 0 {
			slices.Sort(caps)
		}
		if !agrees(caps) {
			t.Fatalf("canonicalCapabilities(%q) disagrees with NormalizeCapabilities", caps)
		}
	}
}

func TestCapabilityValidationPreservesErrorOrder(t *testing.T) {
	oversize := strings.Repeat("é", MaxCapabilityLen/2+1)
	for _, tc := range []struct{ value, message string }{
		{oversize + "\xff\x07", "is not valid UTF-8"},
		{oversize + "\x07", fmt.Sprintf("is longer than %d bytes", MaxCapabilityLen)},
		{"net\x07work", "contains a control character"},
	} {
		caps := []string{"process", tc.value} // Also out of order for the control-character case.
		if canonicalCapabilities(caps) {
			t.Fatalf("canonicalCapabilities accepted %q", caps)
		}
		_, err := NormalizeCapabilities(caps)
		want := fmt.Sprintf("%s: capability %q %s", shared.ErrValidation, tc.value, tc.message)
		if !errors.Is(err, shared.ErrValidation) || err.Error() != want {
			t.Errorf("NormalizeCapabilities(%q) = %v, want %q", caps, err, want)
		}
	}
}

func BenchmarkValidateCanonicalState(b *testing.B) {
	s := State{
		TenantID: "tenant", AssetID: "asset", PolicyID: "policy", UpdatedBy: "operator", Version: 1,
		Capabilities: []string{"file", "network", "privilege", "process"},
	}
	s.Audit.CreatedAt = s.Audit.CreatedAt.AddDate(2026, 0, 0)
	s.Audit.UpdatedAt = s.Audit.CreatedAt
	b.ReportAllocs()
	for b.Loop() {
		if err := s.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
