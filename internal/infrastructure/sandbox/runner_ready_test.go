package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestNewRunnerReadyClassifiesConstructionFailures pins which constructor results are worth
// waiting for. A refused bubblewrap probe, a missing bwrap or an unbuildable seccomp filter is
// returned on the first attempt under its own name; only a runner that cannot yet enforce
// limits, a timed-out probe or an unclassified error is retried until the readiness window ends.
func TestNewRunnerReadyClassifiesConstructionFailures(t *testing.T) {
	probeRefused := permanentConstruction(fmt.Errorf("%w: bubblewrap isolation self-check failed: exit status 1: bwrap: Can't mount proc on /newroot/proc: Operation not permitted", ErrUnavailable))
	bwrapMissing := permanentConstruction(fmt.Errorf("%w: bubblewrap (bwrap) not found", ErrUnavailable))
	probeTimedOut := fmt.Errorf("%w: bubblewrap isolation self-check failed: probe timed out: %v", ErrUnavailable, context.DeadlineExceeded)
	noLimits := &Runner{}
	fallback := &Runner{systemdRun: "/usr/bin/systemd-run"}
	direct := &Runner{directCgroupRoot: "/sys/fs/cgroup/synapse"}

	tests := []struct {
		name          string
		requireDirect bool
		results       []func() (*Runner, error)
		window        time.Duration
		wantRunner    *Runner
		wantCalls     int
		wantRetried   bool
		wantContains  []string
		wantAbsent    []string
	}{
		{
			name:         "refused probe returns at once",
			results:      []func() (*Runner, error){func() (*Runner, error) { return nil, probeRefused }},
			window:       2 * time.Second,
			wantCalls:    1,
			wantContains: []string{"bubblewrap isolation self-check failed", "Can't mount proc"},
			wantAbsent:   []string{"cgroup"},
		},
		{
			name:          "refused probe returns at once on the direct cgroup path",
			requireDirect: true,
			results:       []func() (*Runner, error){func() (*Runner, error) { return nil, probeRefused }},
			window:        2 * time.Second,
			wantCalls:     1,
			wantContains:  []string{"bubblewrap isolation self-check failed"},
			wantAbsent:    []string{"cgroup"},
		},
		{
			name:         "missing bwrap returns at once",
			results:      []func() (*Runner, error){func() (*Runner, error) { return nil, bwrapMissing }},
			window:       2 * time.Second,
			wantCalls:    1,
			wantContains: []string{"bubblewrap (bwrap) not found"},
			wantAbsent:   []string{"cgroup"},
		},
		{
			name:         "runner without limits is retried until the window ends",
			results:      []func() (*Runner, error){func() (*Runner, error) { return noLimits, nil }},
			window:       30 * time.Millisecond,
			wantRetried:  true,
			wantContains: []string{"cgroup limits are required but unavailable"},
		},
		{
			name:         "timed-out probe is retried until the window ends",
			results:      []func() (*Runner, error){func() (*Runner, error) { return nil, probeTimedOut }},
			window:       30 * time.Millisecond,
			wantRetried:  true,
			wantContains: []string{"cgroup limits are required but unavailable", "probe timed out"},
		},
		{
			name:          "direct path keeps waiting for a delegated cgroup",
			requireDirect: true,
			results:       []func() (*Runner, error){func() (*Runner, error) { return fallback, nil }},
			window:        30 * time.Millisecond,
			wantRetried:   true,
			wantContains:  []string{"direct delegated cgroup is required but unavailable"},
		},
		{
			name: "limits that appear after retries are accepted",
			results: []func() (*Runner, error){
				func() (*Runner, error) { return noLimits, nil },
				func() (*Runner, error) { return nil, probeTimedOut },
				func() (*Runner, error) { return nil, errors.New("constructor unavailable") },
				func() (*Runner, error) { return fallback, nil },
			},
			window:     time.Hour,
			wantRunner: fallback,
			wantCalls:  4,
		},
		{
			name:          "direct cgroup that appears after retries is accepted and required",
			requireDirect: true,
			results: []func() (*Runner, error){
				func() (*Runner, error) { return fallback, nil },
				func() (*Runner, error) { return nil, probeTimedOut },
				func() (*Runner, error) { return direct, nil },
			},
			window:     time.Hour,
			wantRunner: direct,
			wantCalls:  3,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tc.window)
			defer cancel()
			calls := 0
			construct := func(time.Duration, int, int64, int) (*Runner, error) {
				i := calls
				if i >= len(tc.results) {
					i = len(tc.results) - 1
				}
				calls++
				return tc.results[i]()
			}
			start := time.Now()
			runner, err := newRunnerReady(ctx, time.Second, 0, 0, 0, time.Millisecond, tc.requireDirect, construct)
			elapsed := time.Since(start)

			if tc.wantRunner != nil {
				if err != nil {
					t.Fatalf("newRunnerReady() error = %v, want runner", err)
				}
				if runner != tc.wantRunner {
					t.Fatalf("newRunnerReady() = %#v, want %#v", runner, tc.wantRunner)
				}
				if tc.requireDirect && !runner.directCgroupRequired {
					t.Fatal("direct-path runner must require its direct cgroup")
				}
				if calls != tc.wantCalls {
					t.Fatalf("constructor calls = %d, want %d", calls, tc.wantCalls)
				}
				return
			}
			if runner != nil {
				t.Fatalf("newRunnerReady() runner = %#v, want nil", runner)
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("newRunnerReady() error = %v, want ErrUnavailable", err)
			}
			if tc.wantRetried {
				if calls < 2 {
					t.Fatalf("constructor calls = %d, want retries until the window ends", calls)
				}
			} else {
				if calls != tc.wantCalls {
					t.Fatalf("constructor calls = %d, want %d", calls, tc.wantCalls)
				}
				if elapsed >= tc.window {
					t.Fatalf("permanent failure took %s, want a return before the %s window ends", elapsed, tc.window)
				}
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(err.Error(), absent) {
					t.Errorf("error %q must not mention %q", err, absent)
				}
			}
		})
	}
}

// TestPermanentConstructionErrorKeepsItsCause pins that the marker is transparent to callers:
// they still match ErrUnavailable and read the original message.
func TestPermanentConstructionErrorKeepsItsCause(t *testing.T) {
	cause := fmt.Errorf("%w: seccomp self-check failed: boom", ErrUnavailable)
	err := permanentConstruction(cause)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("errors.Is(%v, ErrUnavailable) = false", err)
	}
	if err.Error() != cause.Error() {
		t.Fatalf("Error() = %q, want %q", err.Error(), cause.Error())
	}
	var permanent permanentConstructionError
	if !errors.As(fmt.Errorf("wrapped: %w", err), &permanent) {
		t.Fatal("a wrapped permanent error must still be recognized")
	}
}
