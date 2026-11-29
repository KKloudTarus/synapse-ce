package config

import (
	"testing"
	"time"
)

// TestValidateLeaderStopBound: a renewal, one retry, the poll, the stop bound and the skew allowance must
// fit inside the term.
func TestValidateLeaderStopBound(t *testing.T) {
	for _, tc := range []struct {
		term, renew, bound time.Duration
		ok                 bool
	}{
		{15 * time.Second, 5 * time.Second, 5 * time.Second, true},
		{15 * time.Second, 5 * time.Second, 6 * time.Second, false}, // 5 + 1 retry + 1 + 6 + 2 skew = 15: no room
		{15 * time.Second, 5 * time.Second, 5*time.Second + 999*time.Millisecond, true},
		{15 * time.Second, 5 * time.Second, 0, false},
		{60 * time.Second, 10 * time.Second, 30 * time.Second, true},
	} {
		err := Config{LeaderTerm: tc.term, LeaderRenew: tc.renew, LeaderStopBound: tc.bound}.ValidateLeaderStopBound()
		if (err == nil) != tc.ok {
			t.Fatalf("term=%s renew=%s bound=%s: err=%v, want ok=%v", tc.term, tc.renew, tc.bound, err, tc.ok)
		}
	}
	defaults := Load()
	if err := defaults.ValidateLeaderStopBound(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if defaults.LeaderRenew != 3*time.Second || defaults.LeaderStopBound != 5*time.Second || defaults.LeaderTerm != 15*time.Second {
		t.Fatalf("defaults term=%s renew=%s stop=%s, want 15s/3s/5s", defaults.LeaderTerm, defaults.LeaderRenew, defaults.LeaderStopBound)
	}
}
