package benchcore

import (
	"math"
	"testing"
)

// TestSplitMix64ReferenceVectors pins the generator to the published SplitMix64 outputs for seed 0, so a
// recorded seed reproduces the same resamples on any platform.
func TestSplitMix64ReferenceVectors(t *testing.T) {
	g := splitMix64{}
	for i, want := range []uint64{0xe220a8397b1dcdaf, 0x6e789e6aa1b965f4, 0x06c45d188009454f} {
		if got := g.next(); got != want {
			t.Fatalf("output %d = %#x, want %#x", i, got, want)
		}
	}
}

func TestBelowStaysInRangeAndCoversIt(t *testing.T) {
	g := splitMix64{state: 1640}
	seen := make([]int, 7)
	for range 7000 {
		v := g.below(7)
		if v >= 7 {
			t.Fatalf("below(7) = %d", v)
		}
		seen[v]++
	}
	for i, n := range seen {
		if n < 850 || n > 1150 {
			t.Fatalf("value %d drawn %d times of 7000", i, n)
		}
	}
}

// TestBelowRejectsTheBiasedRange: with n just above 2^63 almost half of the raw outputs fall in the
// biased range and must be redrawn. The expected values come from an independent implementation.
func TestBelowRejectsTheBiasedRange(t *testing.T) {
	g := splitMix64{state: 1640}
	n := uint64(1)<<63 + 1
	for i, want := range []uint64{5749986050543815512, 2733525215869117921, 1485756965374514277, 135917388940396927} {
		if got := g.below(n); got != want {
			t.Fatalf("draw %d = %d, want %d", i, got, want)
		}
	}
}

func TestWilsonInterval(t *testing.T) {
	cases := []struct {
		k, n         int
		lower, upper float64
	}{
		{0, 10, 0, 0.277533},
		{10, 10, 0.722467, 1},
		{5, 10, 0.236593, 0.763407},
		{120, 160, 0.677576, 0.810701},
	}
	for _, c := range cases {
		e := wilson(c.k, c.n)
		if e == nil || e.Lower != c.lower || e.Upper != c.upper || e.Value != round6(float64(c.k)/float64(c.n)) {
			t.Fatalf("wilson(%d, %d) = %+v, want [%v, %v]", c.k, c.n, e, c.lower, c.upper)
		}
	}
	if wilson(0, 0) != nil {
		t.Fatal("no trials has no interval")
	}
}

func TestPercentileBounds(t *testing.T) {
	values := make([]float64, 2000)
	for i := range values {
		values[i] = float64(i)
	}
	lower, upper, ok := percentileBounds(values, 0.95)
	if !ok || lower != 50 || upper != 1949 {
		t.Fatalf("bounds %v %v %v", lower, upper, ok)
	}
	if _, _, ok := percentileBounds(values[:10], 0.95); ok {
		t.Fatal("ten resamples cannot carry a 95% interval")
	}
	if round6(-1e-9) != 0 || math.Signbit(round6(-1e-9)) {
		t.Fatal("round6 must not emit negative zero")
	}
}
