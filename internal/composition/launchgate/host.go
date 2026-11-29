package launchgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/composition/sandboxcheck"
	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
)

// maxHelperOutput bounds what the gate reads from systemctl and the conformance helper.
const (
	maxHelperOutput = 1 << 20
	maxHelperStderr = 2 << 10
)

// SystemctlUnits reads a unit's ActiveState through systemctl with an argv array. The unit name was
// validated by config.ValidateWorkerLaunchGate, and "--" ends option parsing before it.
type SystemctlUnits struct {
	// Path is the systemctl executable; empty uses the first of systemctlPaths that exists, never a
	// PATH lookup.
	Path string
}

// systemctlPaths are the absolute locations the gate runs systemctl from, in order.
var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

func firstExisting(paths []string, exists func(string) bool) (string, bool) {
	for _, p := range paths {
		if exists(p) {
			return p, true
		}
	}
	return "", false
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func (s SystemctlUnits) ActiveState(ctx context.Context, unit string) (string, error) {
	bin := s.Path
	if bin == "" {
		found, ok := firstExisting(systemctlPaths, fileExists)
		if !ok {
			return "", fmt.Errorf("systemctl is not installed at %s", strings.Join(systemctlPaths, " or "))
		}
		bin = found
	}
	out, err := runBounded(ctx, bin, "show", "--property=ActiveState", "--value", "--", unit)
	if err != nil {
		return "", fmt.Errorf("systemctl show: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// HelperConformance runs synapse-sandbox-check in full strict mode with a JSON report on stdout. It
// is the same helper and arguments the systemd unit and the Helm startup probe run.
type HelperConformance struct {
	// ReadyWait is how long the helper waits for delegated cgroup controllers. Zero makes one
	// immediate attempt, which keeps a development start fast; the outcome is still strict.
	ReadyWait time.Duration
}

func (h HelperConformance) Run(ctx context.Context, bin string) (sandboxcheck.Report, error) {
	if !filepath.IsAbs(bin) {
		return sandboxcheck.Report{}, fmt.Errorf("helper path %q must be absolute", bin)
	}
	wait := max(h.ReadyWait, 0)
	out, runErr := runBounded(ctx, bin, "-mode=full", "-strict", "-output=-", "-ready-wait="+wait.String())
	var report sandboxcheck.Report
	if err := json.Unmarshal(out, &report); err != nil {
		if runErr != nil {
			return sandboxcheck.Report{}, runErr
		}
		return sandboxcheck.Report{}, fmt.Errorf("decode conformance report: %w", err)
	}
	// A failing suite exits 1 and still writes its report. The exit error is returned with it, so a
	// report from a run that did not exit cleanly never counts as a pass.
	return report, runErr
}

// runBounded runs bin with args, never through a shell, and returns at most maxHelperOutput bytes
// of stdout. On a non-zero exit the error carries the first maxHelperStderr bytes of stderr.
func runBounded(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: maxHelperOutput}
	// The first lines of stderr carry the reason a helper gave up, such as missing bubblewrap.
	cmd.Stderr = &limitedWriter{w: &stderr, n: maxHelperStderr}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			msg := fmt.Sprintf("%s exited %d", filepath.Base(bin), exitErr.ExitCode())
			if detail := strings.Join(strings.Fields(stderr.String()), " "); detail != "" {
				msg += ": " + redact.String(detail, nil)
			}
			return stdout.Bytes(), errors.New(msg)
		}
		return stdout.Bytes(), err
	}
	return stdout.Bytes(), nil
}

// limitedWriter keeps the first n bytes and accepts the rest so the child never blocks on a pipe.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		keep := p
		if len(keep) > l.n {
			keep = keep[:l.n]
		}
		written, err := l.w.Write(keep)
		l.n -= written
		if err != nil {
			return written, err
		}
	}
	return len(p), nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// UnderSystemd reports whether this process is a systemd service, from facts the service environment
// cannot forge: systemd is the running init (/run/systemd/system exists) and the process's cgroup v2
// path runs through a ".service" unit, as /system.slice/synapse-worker.service or its delegated
// synapse-manager child does. An EnvironmentFile line cannot set either, and running the binary by
// hand from a login shell places it in a session scope, not a service.
func UnderSystemd(isDir func(string) bool, readFile func(string) ([]byte, error)) bool {
	if !isDir("/run/systemd/system") {
		return false
	}
	data, err := readFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		cgroupPath, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		if !ok {
			continue
		}
		for _, segment := range strings.Split(cgroupPath, "/") {
			if strings.HasSuffix(segment, ".service") {
				return true
			}
		}
	}
	return false
}

// New wires the production gate from configuration. broker is the worker's egress broker client;
// a nil broker fails the broker check.
func New(cfg config.Config, mode string, broker BrokerProber) Gate {
	return newGate(cfg, mode, broker, UnderSystemd(dirExists, os.ReadFile))
}

func newGate(cfg config.Config, mode string, broker BrokerProber, underSystemd bool) Gate {
	// At first boot the delegated controllers can appear moments after the unit starts; an enforcing
	// gate waits for them as the systemd unit does. Report mode does not hold a development start.
	readyWait := 60 * time.Second
	if mode == config.LaunchGateReport {
		readyWait = 0
	}
	return Gate{
		Mode:         mode,
		Units:        cfg.WorkerLaunchUnits,
		UnitChecker:  SystemctlUnits{},
		Broker:       broker,
		RequireUnits: cfg.IsProduction() && underSystemd,
		Sandbox:      HelperConformance{ReadyWait: readyWait},
		SandboxBin:   cfg.SandboxCheckBin,
		Dependencies: Dependencies(cfg),
		Pins:         cfg.ToolHashes,
		// TOFU off: the gate checks authoritative pins only and records nothing.
		Verifier: binregistry.New(cfg.ToolHashes, false),
	}
}
