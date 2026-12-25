package misconfig

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The reasons for a renderer that never ran. They are fixed: the underlying error can name a host path.
const (
	helmNotFound        = "the helm binary was not found, so the chart's values were not applied"
	kustomizeNotFound   = "the kustomize binary was not found, so overlay patches were not applied"
	helmNotStarted      = "the helm renderer could not start on the scan host, so the chart's values were not applied"
	kustomizeNotStarted = "the kustomize renderer could not start on the scan host, so overlay patches were not applied"
)

// rendererNotStarted reports whether a render ended before helm or kustomize ran, so the cause is the scan
// host and not the chart or overlay. A cancelled or timed-out run and a non-zero exit of the renderer itself
// are not start failures.
func rendererNotStarted(ctx context.Context, res ports.ToolResult, err error) bool {
	if err != nil {
		if ctx.Err() != nil || res.TimedOut || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false
		}
		var exit *exec.ExitError
		return !errors.As(err, &exit) || cannotExecute(exit.ExitCode())
	}
	// A binary for another architecture is run as a shell script, and the shell then reports a syntax error with exit
	// code 2, after the absolute path of the binary. Helm and kustomize exit 1 for a bad chart or overlay and 2 only
	// for a panic, whose text starts otherwise.
	if cannotExecute(res.ExitCode) || res.ExitCode == 2 && bytes.HasPrefix(res.Stderr, []byte("/")) && bytes.Contains(res.Stderr, []byte("yntax error: ")) {
		return true
	}
	// The sandbox wrappers exit 1 themselves when they cannot reach the renderer. Bubblewrap starts its message
	// with its name and systemd-run with "Failed to"; helm and kustomize start theirs with "Error:".
	return res.ExitCode == 1 && len(res.Stdout) == 0 &&
		(bytes.HasPrefix(res.Stderr, []byte("bwrap: ")) || bytes.HasPrefix(res.Stderr, []byte("Failed to ")))
}

// notStartedReason tells a binary that is missing from the PATH of this process from one that is there and
// cannot run. The scan sandbox resolves the binary on the same PATH, so a sandboxed and a direct scan agree.
func notStartedReason(bin, notFound, notStarted string) string {
	if _, err := exec.LookPath(bin); err == nil {
		return notStarted
	}
	// LookPath also reports a file without execute permission, or one in the current directory, as an error.
	candidates := []string{bin}
	if filepath.Base(bin) == bin {
		candidates = nil
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			candidates = append(candidates, filepath.Join(dir, bin))
		}
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return notStarted
		}
	}
	return notFound
}

// cannotExecute reports the exit codes of a shell wrapper whose target cannot be executed or is missing.
func cannotExecute(code int) bool { return code == 126 || code == 127 }
