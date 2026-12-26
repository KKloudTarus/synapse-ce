package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stubBubblewrap puts a bwrap on PATH that counts its calls and then runs script.
func stubBubblewrap(t *testing.T, script string) (calls func() int) {
	t.Helper()
	if !seccompSupported {
		t.Skip("the sandbox self-check is Linux-only")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	body := "#!/bin/sh\necho call >> '" + log + "'\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, "bwrap"), []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return func() int {
		data, _ := os.ReadFile(log)
		return strings.Count(string(data), "call\n")
	}
}

// TestNewRunnerReadyRetriesOnlyCausesThatCanClear runs the real self-check against a bwrap stand-in. A
// shortage on the host or a killed probe is retried; a refusal is returned after one attempt.
func TestNewRunnerReadyRetriesOnlyCausesThatCanClear(t *testing.T) {
	fail := func(message string) string { return "echo \"bwrap: " + message + "\" >&2; exit 1" }
	for _, tc := range []struct {
		name, script string
		retried      bool
	}{
		{"no process slot", fail("Creating new namespace failed: Resource temporarily unavailable"), true},
		{"no memory", fail("Can't fork for pid 1: Cannot allocate memory"), true},
		{"no descriptor", fail("pipe2(): Too many open files"), true},
		{"no descriptor on the host", fail("eventfd(): Too many open files in system"), true},
		{"no space", fail("Can't mkdir newroot: No space left on device"), true},
		{"mount limit reached", fail("Can't bind mount: Limit exceeded (ENOSPC). (Hint: Check mount-max)"), true},
		{"shortage after long output", "printf '%0600d\\n' 0 >&2; " + fail("Can't fork for pid 1: Resource temporarily unavailable"), true},
		{"probe killed", "kill -KILL $$", true},
		{"sandboxed child killed", "exit 137", true},
		{"system call refused by a seccomp policy", "kill -SYS $$", false},
		{"system call of the child refused by a seccomp policy", "exit 159", false},
		{"proc mount refused", fail("Can't mount proc on /newroot/proc: Operation not permitted"), false},
		{"loopback refused", fail("loopback: Failed RTM_NEWADDR: Operation not permitted"), false},
		{"user namespaces refused", fail("No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces."), false},
		{"unknown cause", "exit 1", false},
		{"shortage named before the refusal", fail("Resource temporarily unavailable: Permission denied"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := stubBubblewrap(t, tc.script)
			window := 10 * time.Second
			if tc.retried {
				window = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), window)
			defer cancel()
			start := time.Now()
			runner, err := NewRunnerReady(ctx, time.Second, 0, 0, 0, time.Millisecond)
			if runner != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("runner = %v, error = %v, want no runner and ErrUnavailable", runner, err)
			}
			if !strings.Contains(err.Error(), "bubblewrap isolation self-check failed") {
				t.Fatalf("error %q does not name the self-check", err)
			}
			if tc.retried {
				if calls() < 2 {
					t.Fatalf("bwrap ran %d times, want a retry", calls())
				}
				return
			}
			if calls() != 1 || time.Since(start) >= window || strings.Contains(err.Error(), "cgroup") {
				t.Fatalf("bwrap ran %d times in %s: %v, want the refusal under its own name at once", calls(), time.Since(start), err)
			}
		})
	}
}

// A shortage that clears must not cost the start: the next attempt gets past the self-check.
func TestNewRunnerReadyRecoversFromAShortage(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "failed-once")
	calls := stubBubblewrap(t, "if [ ! -e '"+marker+"' ]; then : > '"+marker+"'; echo 'bwrap: Creating new namespace failed: Resource temporarily unavailable' >&2; exit 1; fi; exit 0")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var built *Runner
	_, _ = newRunnerReady(ctx, time.Second, 0, 0, 0, time.Millisecond, false, func(timeout time.Duration, maxOut int, memMax int64, pidsMax int) (*Runner, error) {
		runner, err := NewRunner(timeout, maxOut, memMax, pidsMax)
		if built = runner; runner != nil {
			cancel() // whether this host has a cgroup limiter does not matter here
		}
		return runner, err
	})
	if built == nil || calls() != 2 {
		t.Fatalf("runner = %v after %d attempts, want one on the second", built, calls())
	}
}

func TestTransientSelfCheckReadsTypedErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&os.PathError{Op: "fork/exec", Path: "/usr/bin/bwrap", Err: syscall.EAGAIN}, true},
		{&os.PathError{Op: "fork/exec", Path: "/usr/bin/bwrap", Err: syscall.ENOMEM}, true},
		{os.NewSyscallError("pipe2", syscall.EMFILE), true},
		{os.NewSyscallError("pipe2", syscall.ENFILE), true},
		{&os.PathError{Op: "write", Path: "/tmp/filter", Err: syscall.ENOSPC}, true},
		{context.DeadlineExceeded, true},
		{&os.PathError{Op: "fork/exec", Path: "/usr/bin/bwrap", Err: syscall.EACCES}, false},
		{&os.PathError{Op: "open", Path: "/tmp/filter", Err: syscall.ENOENT}, false},
		{errors.New("seccomp: resource temporarily unavailable"), false},
	} {
		if got := transientSelfCheck(fmt.Errorf("%w: self-check failed: %w", ErrUnavailable, tc.err), "unused"); got != tc.want {
			t.Errorf("transientSelfCheck(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}
}

// Bubblewrap words a reached limit and user namespaces turned off by the operator the same way.
func TestTransientSelfCheckRefusesDisabledUserNamespaces(t *testing.T) {
	stubBubblewrap(t, "echo 'bwrap: Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)' >&2; exit 1")
	filter, err := seccompFile()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = filter.Close() }()
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatal(err)
	}
	probeErr := probeBubblewrap(bwrap, filter)
	for limit, want := range map[string]bool{"0\n": false, "63208\n": true} {
		file := filepath.Join(t.TempDir(), "limit")
		if err := os.WriteFile(file, []byte(limit), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := transientSelfCheck(probeErr, file); got != want {
			t.Errorf("limit %q: transient = %t, want %t (%v)", limit, got, want, probeErr)
		}
	}
}

func TestNewRunnerReportsAnUnusableTempDirectoryAsPermanent(t *testing.T) {
	calls := stubBubblewrap(t, "exit 0")
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	_, err := NewRunner(time.Second, 0, 0, 0)
	var permanent permanentConstructionError
	if !errors.As(err, &permanent) || !strings.Contains(err.Error(), "seccomp self-check failed") || calls() != 0 {
		t.Fatalf("error = %v after %d probes, want a permanent seccomp failure", err, calls())
	}
}
