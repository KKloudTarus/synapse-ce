package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// fakeClock advances only when the wait sleeps or an attempt takes time.
type fakeClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

func testDBWait(clock *fakeClock, budget time.Duration) dbWait {
	w := newDBWait(budget)
	w.now = clock.Now
	w.sleep = clock.Sleep
	w.jitter = func(d time.Duration) time.Duration { return d }
	return w
}

func TestEqualJitterStaysWithinHalfAndFullStep(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 2000 {
		d := equalJitter(30 * time.Second)
		if d < 15*time.Second || d > 30*time.Second {
			t.Fatalf("equalJitter(30s) = %s, want within [15s, 30s]", d)
		}
		seen[d] = true
	}
	if len(seen) < 100 {
		t.Fatalf("equalJitter produced %d distinct delays in 2000 draws; retries would stay in lockstep", len(seen))
	}
	if got := equalJitter(1); got != 1 {
		t.Fatalf("equalJitter(1ns) = %s", got)
	}
	if newDBWait(time.Minute).jitter == nil {
		t.Fatal("the production wait must jitter its retries")
	}
}

func TestWaitForShared(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	outage := errors.New("dial tcp 10.0.0.5:5432: connect: connection refused")

	t.Run("first attempt succeeds without sleeping", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(0, 0)}
		got, err := waitForShared(context.Background(), testDBWait(clock, 10*time.Minute), "database", func(context.Context) (string, error) { return "pool", nil }, log)
		if err != nil || got != "pool" || len(clock.sleeps) != 0 {
			t.Fatalf("got %q, %v, sleeps %v", got, err, clock.sleeps)
		}
	})

	t.Run("an outage that ends inside the budget recovers with capped backoff", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(0, 0)}
		attempts := 0
		got, err := waitForShared(context.Background(), testDBWait(clock, 10*time.Minute), "database", func(context.Context) (string, error) {
			attempts++
			if attempts < 8 {
				return "", outage
			}
			return "pool", nil
		}, log)
		if err != nil || got != "pool" || attempts != 8 {
			t.Fatalf("got %q, %v after %d attempts", got, err, attempts)
		}
		want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
		if !equalDurations(clock.sleeps, want) {
			t.Fatalf("sleeps = %v, want %v", clock.sleeps, want)
		}
	})

	t.Run("an outage longer than the budget fails after the budget, not before", func(t *testing.T) {
		start := time.Unix(0, 0)
		clock := &fakeClock{now: start}
		attempts := 0
		_, err := waitForShared(context.Background(), testDBWait(clock, 10*time.Minute), "database", func(context.Context) (string, error) {
			attempts++
			return "", outage
		}, log)
		if err == nil || !errors.Is(err, outage) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want the outage wrapped", err)
		}
		if waited := clock.now.Sub(start); waited != 10*time.Minute {
			t.Fatalf("waited %s, want the full 10m budget", waited)
		}
		for _, d := range clock.sleeps {
			if d > 30*time.Second {
				t.Fatalf("a retry slept %s, above the 30s cap", d)
			}
		}
		if attempts < 20 || attempts > 30 {
			t.Fatalf("attempts = %d, want about one every 30s over 10m", attempts)
		}
	})

	t.Run("each retry sleeps the jittered step", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(0, 0)}
		w := testDBWait(clock, 10*time.Minute)
		w.jitter = func(d time.Duration) time.Duration { return d / 2 }
		attempts := 0
		_, _ = waitForShared(context.Background(), w, "database", func(context.Context) (string, error) {
			attempts++
			if attempts < 4 {
				return "", outage
			}
			return "pool", nil
		}, log)
		want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
		if !equalDurations(clock.sleeps, want) {
			t.Fatalf("sleeps = %v, want %v", clock.sleeps, want)
		}
	})

	t.Run("a zero budget tries once", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(0, 0)}
		attempts := 0
		_, err := waitForShared(context.Background(), testDBWait(clock, 0), "database", func(context.Context) (string, error) {
			attempts++
			return "", outage
		}, log)
		if err == nil || attempts != 1 || len(clock.sleeps) != 0 {
			t.Fatalf("err=%v attempts=%d sleeps=%v", err, attempts, clock.sleeps)
		}
	})

	t.Run("each attempt is bounded", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(0, 0)}
		_, _ = waitForShared(context.Background(), testDBWait(clock, 0), "database", func(ctx context.Context) (string, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > databaseAttemptTimeout {
				t.Fatalf("attempt deadline = %v, %t; want within %s", deadline, ok, databaseAttemptTimeout)
			}
			return "", outage
		}, log)
	})

	t.Run("a stop during the wait returns the context error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		clock := &fakeClock{now: time.Unix(0, 0)}
		attempts := 0
		_, err := waitForShared(ctx, testDBWait(clock, 10*time.Minute), "database", func(context.Context) (string, error) {
			attempts++
			if attempts == 2 {
				cancel()
			}
			return "", outage
		}, log)
		if !errors.Is(err, context.Canceled) || errors.Is(err, outage) || attempts != 2 {
			t.Fatalf("err=%v attempts=%d, want context.Canceled after 2 attempts", err, attempts)
		}
	})

	t.Run("a stop on the last attempt is a stop, not an outage", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		clock := &fakeClock{now: time.Unix(0, 0)}
		_, err := waitForShared(ctx, testDBWait(clock, 0), "database", func(context.Context) (string, error) {
			cancel()
			return "", outage
		}, log)
		if !errors.Is(err, context.Canceled) || errors.Is(err, outage) {
			t.Fatalf("err=%v, want context.Canceled", err)
		}
	})

	t.Run("the real sleep honours the stop", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
			t.Fatalf("sleepContext() = %v", err)
		}
		if err := sleepContext(context.Background(), time.Millisecond); err != nil {
			t.Fatalf("sleepContext() = %v", err)
		}
	})
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestLaunchReadyMarker(t *testing.T) {
	t.Run("clear removes a stale marker and tolerates none", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "launch-gate.ready")
		if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := launchReadyMarker{path: path}
		if err := m.clear(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale marker still present: %v", err)
		}
		if err := m.clear(); err != nil {
			t.Fatalf("clear() without a marker = %v", err)
		}
	})

	t.Run("clear reports a marker it cannot remove", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "launch-gate.ready")
		if err := os.MkdirAll(filepath.Join(dir, "child"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (launchReadyMarker{path: dir}).clear(); err == nil {
			t.Fatal("clear() of a non-empty directory succeeded")
		}
	})

	t.Run("mark writes the file atomically and leaves no temporary file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "launch-gate.ready")
		m := launchReadyMarker{path: path, now: func() time.Time { return time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC) }}
		if err := m.mark("enforce"); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "launch gate passed mode=enforce at=2026-11-29T00:00:00Z\n" {
			t.Fatalf("marker = %q", got)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Fatalf("directory holds %d entries, want only the marker", len(entries))
		}
	})

	t.Run("mark fails when the directory is missing", func(t *testing.T) {
		m := launchReadyMarker{path: filepath.Join(t.TempDir(), "absent", "launch-gate.ready")}
		if err := m.mark("enforce"); err == nil {
			t.Fatal("mark() into a missing directory succeeded")
		}
	})

	t.Run("an empty path does nothing", func(t *testing.T) {
		m := launchReadyMarker{}
		if err := m.clear(); err != nil {
			t.Fatal(err)
		}
		if err := m.mark("enforce"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestMainClearsTheMarkerBeforeTheDatabaseWait pins main's order: the stale marker goes before the
// database wait, which precedes the launch gate, and the outage exits with its own status.
func TestMainClearsTheMarkerBeforeTheDatabaseWait(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	clear := strings.Index(src, "if err := launchReady.clear(); err != nil {")
	wait := strings.Index(src, "pool, err := waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), \"database\"")
	gate := strings.Index(src, "gateErr := runLaunchGate(ctx, cfg, broker, launchReady, telemetry, log)")
	if clear < 0 || wait < 0 || gate < 0 || !(clear < wait && wait < gate) {
		t.Fatalf("order clear=%d wait=%d gate=%d, want clear < wait < gate", clear, wait, gate)
	}
	if !strings.Contains(src[wait:wait+900], "os.Exit(exitSharedDependency)") {
		t.Fatal("an exhausted database wait must exit with exitSharedDependency")
	}
	if strings.Contains(src, "postgres.ConnectPool(startup") || strings.Count(src, "postgres.ConnectPool(") != 1 {
		t.Fatal("the worker must reach its database only through setupDatabase inside the wait")
	}
	if !strings.Contains(src, `return nil, fmt.Errorf("db connect: %w", withoutDSN(err))`) {
		t.Fatal("a DSN parse error must lose its text before the wait logs it")
	}
	// The object store is shared too: its startup check runs inside the same bounded wait.
	blobWait := strings.Index(src, `bs, berr := waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "object store"`)
	if blobWait < 0 || strings.Count(src, "blob.NewMinIO(") != 1 || !strings.Contains(src[blobWait:blobWait+900], "blob.NewMinIO(attempt,") {
		t.Fatal("the object store check must run only inside waitForShared")
	}
	if !strings.Contains(src[blobWait:blobWait+1200], "os.Exit(exitSharedDependency)") {
		t.Fatal("an exhausted object store wait must exit with exitSharedDependency")
	}
}

// TestRunLaunchGateFailsWhenTheMarkerCannotBeWritten: a ready file the probe would never see is a
// local failure, reported like a failed check.
func TestRunLaunchGateFailsWhenTheMarkerCannotBeWritten(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("SYNAPSE_ENV", "production")
	t.Setenv("SYNAPSE_WORKER_PROFILE", "control")
	marker := launchReadyMarker{path: filepath.Join(t.TempDir(), "absent", "launch-gate.ready")}
	if err := runLaunchGate(context.Background(), config.Load(), downBroker{}, marker, workerTelemetry{}, log); err == nil {
		t.Fatal("runLaunchGate() = nil with an unwritable ready file")
	}
}

func TestWithoutDSNDropsTheParseError(t *testing.T) {
	_, err := pgconn.ParseConfig("postgres://synapse:hunter2@db.internal:notaport/synapse")
	if err == nil {
		t.Fatal("expected a parse error")
	}
	got := withoutDSN(fmt.Errorf("postgres parse dsn: %w", err))
	if !errors.Is(got, errDSNUnparsable) || strings.Contains(got.Error(), "hunter2") || strings.Contains(got.Error(), "db.internal") {
		t.Fatalf("withoutDSN() = %v", got)
	}
	outage := errors.New("dial tcp: connection refused")
	if withoutDSN(outage) != outage {
		t.Fatal("withoutDSN() must keep a connection error")
	}
}

func TestExitStatusesAreDistinct(t *testing.T) {
	codes := map[int]string{}
	for name, code := range map[string]int{"local": exitLocalFailure, "gate": exitLaunchGateFailed, "shared": exitSharedDependency} {
		if code <= 0 || code > 255 {
			t.Fatalf("%s status %d is not a failing exit status", name, code)
		}
		if other, dup := codes[code]; dup {
			t.Fatalf("%s and %s share status %d", name, other, code)
		}
		codes[code] = name
	}
}
