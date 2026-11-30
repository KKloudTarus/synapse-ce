package benchcore

import "math"

// wilsonZ95 is the two-sided 95% standard normal quantile the standalone intervals use.
const wilsonZ95 = 1.959963984540054

// Estimate is a proportion with its two-sided interval. Successes over Trials is the point value.
type Estimate struct {
	Successes int     `json:"successes"`
	Trials    int     `json:"trials"`
	Value     float64 `json:"value"`
	Lower     float64 `json:"lower"`
	Upper     float64 `json:"upper"`
}

// wilson is the Wilson score interval for successes out of trials at the 95% level. It stays inside
// [0, 1] and is defined at 0 and n successes, where the normal interval collapses. It returns nil when
// there are no trials. Every value is rounded to six decimals so the bytes of a report do not depend on
// how a platform fuses floating-point operations.
func wilson(successes, trials int) *Estimate {
	if trials <= 0 {
		return nil
	}
	n := float64(trials)
	p := float64(successes) / n
	z2 := wilsonZ95 * wilsonZ95
	denominator := 1 + z2/n
	center := (p + z2/(2*n)) / denominator
	half := wilsonZ95 * math.Sqrt(p*(1-p)/n+z2/(4*n*n)) / denominator
	lower, upper := math.Max(0, center-half), math.Min(1, center+half)
	if successes == 0 {
		lower = 0
	}
	if successes == trials {
		upper = 1
	}
	return &Estimate{Successes: successes, Trials: trials, Value: round6(p), Lower: round6(lower), Upper: round6(upper)}
}

// round6 rounds to six decimals. Comparison decisions are taken on rounded values, so a reported bound
// and the decision drawn from it never disagree.
func round6(v float64) float64 {
	r := math.Round(v*1e6) / 1e6
	if r == 0 {
		return 0 // no negative zero in a report
	}
	return r
}

// splitMix64 is the resampling generator. It is specified here rather than taken from math/rand so a
// recorded seed reproduces the same resamples under any Go release.
type splitMix64 struct{ state uint64 }

func (s *splitMix64) next() uint64 {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// below returns a uniform integer in [0, n) by rejection, so no value is favored by the modulo.
func (s *splitMix64) below(n uint64) uint64 {
	threshold := -n % n // 2^64 mod n
	for {
		if x := s.next(); x >= threshold {
			return x % n
		}
	}
}

// percentileBounds returns the two-sided percentile interval of sorted at the given confidence: it cuts
// floor(alpha/2 * B) resamples from each tail. ok is false when that cut is zero, because the interval
// would then be the sample range and claim more confidence than B resamples can carry.
func percentileBounds(sorted []float64, confidence float64) (lower, upper float64, ok bool) {
	b := len(sorted)
	cut := tailCut(b, confidence)
	if b == 0 || cut < 1 {
		return 0, 0, false
	}
	return sorted[cut], sorted[b-1-cut], true
}
