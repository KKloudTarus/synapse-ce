package config

import (
	"testing"
	"time"
)

// TestOwnerWaitIntervalExceedsTheTakeoverGap: the interval is the lease term unless the largest takeover
// gap (clock skew plus three renew intervals) reaches it, and then it is longer than that gap. Without a
// renew interval it is the term.
func TestOwnerWaitIntervalExceedsTheTakeoverGap(t *testing.T) {
	for _, tc := range []struct {
		term, renew, want time.Duration
	}{
		{15 * time.Second, 3 * time.Second, 15 * time.Second},
		{0, 3 * time.Second, 15 * time.Second},
		{15 * time.Second, 7 * time.Second, 24 * time.Second},
		{60 * time.Second, 10 * time.Second, 60 * time.Second},
		{5 * time.Millisecond, time.Millisecond, LeaderClockSkew + 3*time.Millisecond + LeaderPoll},
		{5 * time.Millisecond, 0, 5 * time.Millisecond},
	} {
		cfg := Config{LeaderTerm: tc.term, LeaderRenew: tc.renew}
		got := cfg.OwnerWaitInterval()
		if got != tc.want {
			t.Errorf("term %s renew %s: interval %s, want %s", tc.term, tc.renew, got, tc.want)
		}
		if gap := LeaderClockSkew + 3*tc.renew; tc.renew > 0 && got <= gap {
			t.Errorf("term %s renew %s: interval %s does not exceed the takeover gap %s", tc.term, tc.renew, got, gap)
		}
	}
}
