package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Exit statuses (#1559 section 5, AC14). systemd restarts the worker on every non-zero status and
// counts each start toward StartLimitBurst; the mark-host-unhealthy hook reads the last status when the
// limit is hit. A local failure repeats fast and ends in a failed unit and a host replacement. A shared
// dependency outage exits only after the database wait, which spaces the starts too far apart to reach
// the limit, and the hook never replaces a host whose last exit was exitSharedDependency.
const (
	// exitLocalFailure: invalid configuration or a local startup step failed.
	exitLocalFailure = 1
	// exitLaunchGateFailed: a launch gate check failed in enforce mode.
	exitLaunchGateFailed = 3
	// exitSharedDependency (EX_TEMPFAIL): the database or the object store stayed unreachable for the
	// whole wait.
	exitSharedDependency = 75
)

// databaseAttemptTimeout bounds one setup attempt of a shared dependency: for the database, connect,
// migrations and the RLS check; for the object store, the bucket check.
const databaseAttemptTimeout = 2 * time.Minute

// dbWait retries the setup of a shared dependency with capped exponential backoff for at most budget. A
// budget of zero makes one attempt.
type dbWait struct {
	budget         time.Duration
	attemptTimeout time.Duration
	minBackoff     time.Duration
	maxBackoff     time.Duration
	now            func() time.Time
	sleep          func(context.Context, time.Duration) error
	// jitter turns a backoff step into the actual delay, so workers that started together do not
	// retry in lockstep when the database returns.
	jitter func(time.Duration) time.Duration
}

func newDBWait(budget time.Duration) dbWait {
	return dbWait{
		budget:         budget,
		attemptTimeout: databaseAttemptTimeout,
		minBackoff:     time.Second,
		maxBackoff:     30 * time.Second,
		now:            time.Now,
		sleep:          sleepContext,
		jitter:         equalJitter,
	}
}

// equalJitter returns a delay in [d/2, d]: it keeps half the backoff as a floor and spreads the rest.
func equalJitter(d time.Duration) time.Duration {
	half := d / 2
	if half <= 0 {
		return d
	}
	//nolint:gosec // Retry jitter is intentionally non-cryptographic.
	return half + rand.N(d-half+1)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// waitForShared runs setup for a dependency the whole fleet shares (the database, the object store)
// until it succeeds, the budget is spent, or ctx ends. Failing to reach a shared dependency says
// nothing about this host: the worker claims nothing while it waits, and exits with
// exitSharedDependency only after the budget. It returns ctx.Err() when ctx ended, so the caller can
// tell a stop from an outage.
func waitForShared[T any](ctx context.Context, w dbWait, dependency string, setup func(context.Context) (T, error), log *slog.Logger) (T, error) {
	var zero T
	deadline := w.now().Add(w.budget)
	backoff := w.minBackoff
	for attempt := 1; ; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, w.attemptTimeout)
		value, err := setup(attemptCtx)
		cancel()
		if err == nil {
			if attempt > 1 {
				log.Info("shared dependency reachable after retries", "dependency", dependency, "attempts", attempt)
			}
			return value, nil
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		remaining := deadline.Sub(w.now())
		if remaining <= 0 {
			return zero, fmt.Errorf("%s setup failed %d times over %s: %w", dependency, attempt, w.budget, err)
		}
		delay := min(w.jitter(backoff), remaining)
		log.Warn("shared dependency setup failed; the worker claims nothing and retries", "dependency", dependency, "attempt", attempt, "retry_in", delay, "wait_remaining", remaining, "err", err)
		if err := w.sleep(ctx, delay); err != nil {
			return zero, err
		}
		backoff = min(backoff*2, w.maxBackoff)
	}
}

// errDSNUnparsable replaces a DSN parse error. pgx redacts the password from that error on a best
// effort basis only, and the database wait logs every failed attempt.
var errDSNUnparsable = errors.New("SYNAPSE_DB_DSN could not be parsed")

// withoutDSN drops a DSN parse error's text, which may quote the DSN, and keeps every other error.
func withoutDSN(err error) error {
	var parse *pgconn.ParseConfigError
	if errors.As(err, &parse) {
		return errDSNUnparsable
	}
	return err
}

// launchReadyMarker is the file a passed launch gate leaves for the Helm startupProbe. An empty path
// disables it. The worker removes it at start, so a marker left by an earlier container in the same
// pod cannot pass the probe for a worker whose gate has not run.
type launchReadyMarker struct {
	path string
	now  func() time.Time
}

// clear removes a marker left from an earlier start.
func (m launchReadyMarker) clear() error {
	if m.path == "" {
		return nil
	}
	if err := os.Remove(m.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove stale launch ready file: %w", err)
	}
	return nil
}

// mark records a passed launch gate in the marker.
func (m launchReadyMarker) mark(mode string) error {
	return m.write("launch gate passed mode=" + mode)
}

// markWithoutGate records that a data-only role is ready; the launch gate does not apply to it.
func (m launchReadyMarker) markWithoutGate() error {
	return m.write("ready; launch gate not applicable to a data-only role")
}

// write writes the marker atomically: a temporary file in the same directory, renamed into place.
func (m launchReadyMarker) write(status string) error {
	if m.path == "" {
		return nil
	}
	now := time.Now
	if m.now != nil {
		now = m.now
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".launch-ready-*")
	if err != nil {
		return fmt.Errorf("create launch ready file: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	_, werr := fmt.Fprintf(tmp, "%s at=%s\n", status, now().UTC().Format(time.RFC3339))
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("write launch ready file: %w", werr)
	}
	if err := os.Rename(name, m.path); err != nil {
		return fmt.Errorf("install launch ready file: %w", err)
	}
	return nil
}
