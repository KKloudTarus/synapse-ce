//go:build linux

package launchgate

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestRealHelperWithoutBubblewrapFailsTheGate builds the real cmd/synapse-sandbox-check and runs it with
// a PATH that holds no bwrap. The helper cannot construct the production runner, so it writes no
// report on stdout and exits non-zero, and the gate's sandbox check fails.
func TestRealHelperWithoutBubblewrapFailsTheGate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, "synapse-sandbox-check")
	build := exec.Command(goBin, "build", "-o", helper, "github.com/KKloudTarus/synapse-ce/cmd/synapse-sandbox-check")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, out)
	}
	t.Setenv("PATH", t.TempDir())

	stdout, runErr := runBounded(context.Background(), helper, "-mode=full", "-strict", "-output=-", "-ready-wait=0s")
	if len(stdout) != 0 {
		t.Fatalf("helper wrote a report without bubblewrap: %q", stdout)
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "exited ") {
		t.Fatalf("helper error = %v, want a non-zero exit", runErr)
	}

	g := Gate{
		Mode:         config.LaunchGateEnforce,
		Broker:       fakeBroker{},
		Sandbox:      HelperConformance{},
		SandboxBin:   helper,
		Dependencies: []Dependency{{Capability: "sandbox-conformance", Path: helper}},
		Verifier:     binregistry.New(nil, false),
	}
	r := g.Run(context.Background())
	c := checkByName(r, CheckSandbox)
	if c.Status != StatusFail || !strings.Contains(c.Reason, "exited ") || !r.Blocks() {
		t.Fatalf("sandbox = %+v (blocks=%t), want a failed check from the helper's exit", c, r.Blocks())
	}
}
