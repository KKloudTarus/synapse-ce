package sandbox

import (
	"testing"
	"time"
)

// NewLiveRunnerForTest builds a runner for a live integration test, or skips the test when this
// host cannot run sandboxed tools at all. NewRunner succeeds on a host where bubblewrap works but
// no delegated cgroup or usable systemd-run exists; every Run then fails closed with ErrUnavailable
// because resource limits are mandatory. That host cannot exercise a live run, so the test skips
// with the same reason production would refuse with, instead of failing on the environment.
func NewLiveRunnerForTest(t testing.TB, timeout time.Duration, maxOut int, memMax int64, pidsMax int) *Runner {
	t.Helper()
	r, err := NewRunner(timeout, maxOut, memMax, pidsMax)
	if err != nil {
		t.Skipf("sandbox unavailable: %v", err)
	}
	if !r.CgroupLimitsEnforced() {
		t.Skip("sandbox unavailable: no delegated cgroup or systemd-run fallback to enforce limits")
	}
	return r
}
