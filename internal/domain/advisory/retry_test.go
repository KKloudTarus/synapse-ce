package advisory

import (
	"cmp"
	"testing"
)

func TestRetryRefusedStopsWithoutProgress(t *testing.T) {
	pending := map[string]bool{"A": true, "B": true}
	calls := 0
	err := RetryRefused(pending, cmp.Compare[string], func(_ string, _ bool) error { calls++; return nil })
	if err != nil || calls != 2 || len(pending) != 2 {
		t.Fatalf("calls=%d pending=%v err=%v", calls, pending, err)
	}
}

func TestRetryRefusedBoundsDisplacementCycles(t *testing.T) {
	pending := map[string]string{"A": "B"}
	calls := 0
	err := RetryRefused(pending, cmp.Compare[string], func(key, displaced string) error {
		calls++
		if calls > maxRefusalPasses {
			t.Fatal("retry limit exceeded")
		}
		delete(pending, key)
		pending[displaced] = key
		return nil
	})
	if err != nil || calls != maxRefusalPasses || len(pending) != 1 {
		t.Fatalf("calls=%d pending=%v err=%v", calls, pending, err)
	}
}
