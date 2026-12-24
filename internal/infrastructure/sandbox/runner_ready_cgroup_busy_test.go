//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func fakeDelegatedCgroupUnit(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	unit := filepath.Join(root, "system.slice", "synapse-worker.service")
	manager := filepath.Join(unit, cgroupManagerName)
	if err := os.MkdirAll(manager, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, value := range map[string]string{
		filepath.Join(unit, "cgroup.controllers"):     "cpu memory pids\n",
		filepath.Join(unit, "cgroup.subtree_control"): "",
		filepath.Join(manager, "cgroup.procs"):        "",
	} {
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return unit
}

// busySubtreeControlWriter returns EBUSY for the first busyWrites subtree_control writes, or
// for every write when busyWrites is negative.
func busySubtreeControlWriter(unit string, busyWrites int) func(string, []byte, os.FileMode) error {
	subtree := filepath.Join(unit, "cgroup.subtree_control")
	writes := 0
	return func(path string, data []byte, mode os.FileMode) error {
		if path == subtree {
			writes++
			if busyWrites < 0 || writes <= busyWrites {
				return &os.PathError{Op: "write", Path: path, Err: syscall.EBUSY}
			}
		}
		return os.WriteFile(path, data, mode)
	}
}

func TestNewRunnerReadyRetriesCgroupWriteBusyUntilLimitsEnforced(t *testing.T) {
	for _, busyWrites := range []int{1, 2} {
		t.Run(fmt.Sprintf("busy for %d writes", busyWrites), func(t *testing.T) {
			unit := fakeDelegatedCgroupUnit(t)
			writeFile := busySubtreeControlWriter(unit, busyWrites)
			attempts := 0
			construct := func(time.Duration, int, int64, int) (*Runner, error) {
				attempts++
				r := &Runner{memMax: 64 << 20, pidsMax: 32}
				if cgroupRoot, err := prepareDelegatedCgroupUnitRootWithWriter(unit, 4321, true, writeFile); err == nil {
					r.attachDelegatedCgroup(cgroupRoot)
				}
				return r, nil
			}
			runner, err := newRunnerReady(context.Background(), time.Second, 0, 64<<20, 32, time.Millisecond, false, construct)
			if err != nil {
				t.Fatalf("newRunnerReady() error = %v", err)
			}
			if !runner.CgroupLimitsEnforced() {
				t.Fatal("runner returned without cgroup limits after the busy writes cleared")
			}
			if attempts != busyWrites+1 {
				t.Fatalf("constructor attempts = %d, want %d", attempts, busyWrites+1)
			}
			assertFileContains(t, filepath.Join(unit, "cgroup.subtree_control"), "+memory +pids")
		})
	}
}

func TestNewRunnerReadyFailsClosedWhenCgroupWriteNeverClears(t *testing.T) {
	unit := fakeDelegatedCgroupUnit(t)
	writeFile := busySubtreeControlWriter(unit, -1)
	attempts := 0
	construct := func(time.Duration, int, int64, int) (*Runner, error) {
		attempts++
		r := &Runner{memMax: 64 << 20, pidsMax: 32}
		if cgroupRoot, err := prepareDelegatedCgroupUnitRootWithWriter(unit, 4321, true, writeFile); err == nil {
			r.attachDelegatedCgroup(cgroupRoot)
		}
		return r, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	runner, err := newRunnerReady(ctx, time.Second, 0, 64<<20, 32, time.Millisecond, false, construct)
	if runner != nil {
		t.Fatalf("newRunnerReady() runner = %#v, want nil when limits never become enforced", runner)
	}
	if !errors.Is(err, ErrUnavailable) || attempts < 2 {
		t.Fatalf("newRunnerReady() error = %v after %d attempts, want ErrUnavailable after retries", err, attempts)
	}
}

func TestCgroupLimitsErrorNamesTheFailedAttach(t *testing.T) {
	r := &Runner{memMax: 64 << 20, pidsMax: 32}
	r.attachDelegatedCgroup(filepath.Join(t.TempDir(), "gone"))
	if err := r.CgroupLimitsError(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CgroupLimitsError() = %v, want the cause of the failed attach", err)
	}
}
